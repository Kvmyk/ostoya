package transport

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// testServer is an in-process SSH server that runs exec requests with a
// POSIX shell, like sshd does with the login shell of the user.
type testServer struct {
	addr     string
	port     uint16
	hostKey  ssh.Signer
	wg       sync.WaitGroup
	listener net.Listener
}

func startServer(t *testing.T, clientKey ssh.PublicKey) *testServer {
	t.Helper()
	sh := requireSh(t)
	srv := &testServer{hostKey: newSigner(t)}
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
			if string(k.Marshal()) == string(clientKey.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unknown client key")
		},
	}
	cfg.AddHostKey(srv.hostKey)
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv.listener = l
	srv.addr = "127.0.0.1"
	srv.port = uint16(l.Addr().(*net.TCPAddr).Port) // #nosec G115 -- TCP ports fit in uint16.
	srv.wg.Add(1)
	go func() {
		defer srv.wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			srv.wg.Add(1)
			go func() {
				defer srv.wg.Done()
				srv.serve(c, cfg, sh)
			}()
		}
	}()
	t.Cleanup(func() {
		_ = l.Close()
		srv.wg.Wait()
	})
	return srv
}

func (srv *testServer) serve(c net.Conn, cfg *ssh.ServerConfig, sh string) {
	conn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		_ = c.Close()
		return
	}
	defer func() { _ = conn.Close() }()
	go ssh.DiscardRequests(reqs)
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			return
		}
		go srv.session(ch, creqs, sh)
	}
}

func (srv *testServer) session(ch ssh.Channel, reqs <-chan *ssh.Request, sh string) {
	defer func() { _ = ch.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for req := range reqs {
		switch req.Type {
		case "exec":
			var p struct{ Command string }
			if err := ssh.Unmarshal(req.Payload, &p); err != nil {
				_ = req.Reply(false, nil)
				return
			}
			_ = req.Reply(true, nil)
			// #nosec G204 -- test server emulates the remote login shell.
			cmd := exec.CommandContext(ctx, sh, "-c", p.Command)
			cmd.Stdin = ch
			cmd.Stdout = ch
			cmd.Stderr = ch.Stderr()
			if err := cmd.Start(); err != nil {
				return
			}
			go func() {
				for r := range reqs {
					if r.Type == "signal" {
						cancel()
					}
					if r.WantReply {
						_ = r.Reply(false, nil)
					}
				}
				cancel()
			}()
			_ = cmd.Wait()
			code := cmd.ProcessState.ExitCode()
			if code < 0 {
				code = 137
			}
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{uint32(code)})) // #nosec G115 -- exit codes are small and non-negative.
			return
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func writeKnownHosts(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "known_hosts")
	data := ""
	for _, l := range lines {
		data += l + "\n"
	}
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func (srv *testServer) host() Host {
	return Host{ID: "test", Address: srv.addr, Port: srv.port, User: "ostoya"}
}

func (srv *testServer) knownHostsLine(key ssh.PublicKey) string {
	return knownhosts.Line([]string{net.JoinHostPort(srv.addr, strconv.Itoa(int(srv.port)))}, key)
}

func pinnedConnector(t *testing.T, srv *testServer, client ssh.Signer, pinned ssh.PublicKey) *SSHConnector {
	t.Helper()
	c, err := NewSSHConnector(SSHConfig{
		KnownHostsFiles:  []string{writeKnownHosts(t, srv.knownHostsLine(pinned))},
		Auth:             []ssh.AuthMethod{ssh.PublicKeys(client)},
		HandshakeTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNewSSHConnectorRequiresPinsAndAuth(t *testing.T) {
	auth := []ssh.AuthMethod{ssh.PublicKeys(newSigner(t))}
	if _, err := NewSSHConnector(SSHConfig{Auth: auth}); !errors.Is(err, ErrHostKey) {
		t.Fatalf("no known_hosts: error = %v, want ErrHostKey", err)
	}
	if _, err := NewSSHConnector(SSHConfig{KnownHostsFiles: []string{filepath.Join(t.TempDir(), "missing")}, Auth: auth}); err == nil {
		t.Fatal("missing known_hosts file was accepted")
	}
	if _, err := NewSSHConnector(SSHConfig{KnownHostsFiles: []string{writeKnownHosts(t)}}); err == nil {
		t.Fatal("connector without authentication was accepted")
	}
}

func TestSSHPinnedHostRunsArgvLiterally(t *testing.T) {
	client := newSigner(t)
	srv := startServer(t, client.PublicKey())
	e, err := pinnedConnector(t, srv, client, srv.hostKey.PublicKey()).Open(context.Background(), srv.host())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	marker := filepath.Join(t.TempDir(), "pwned")
	args := []string{"%s|", "$(touch " + marker + ")", "'; touch " + marker + "; '", "`touch " + marker + "`", "a  b"}
	res, err := e.Run(context.Background(), Command{Path: "printf", Args: args})
	if err != nil {
		t.Fatal(err)
	}
	want := "$(touch " + marker + ")|'; touch " + marker + "; '|`touch " + marker + "`|a  b|"
	if string(res.Stdout) != want || res.ExitCode != 0 {
		t.Fatalf("result = %q exit %d, want %q", res.Stdout, res.ExitCode, want)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("remote shell executed an injected command")
	}

	res, err = e.Run(context.Background(), Command{Path: "sh", Args: []string{"-c", "echo err >&2; exit 3"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 3 || string(res.Stderr) != "err\n" {
		t.Fatalf("result = %+v", res)
	}
	res, err = e.Run(context.Background(), Command{Path: "/nonexistent/ostoya-test"})
	if err != nil || res.ExitCode != ExitNotFound {
		t.Fatalf("missing program: exit %d, err %v", res.ExitCode, err)
	}
}

func TestSSHRejectsMismatchedHostKey(t *testing.T) {
	client := newSigner(t)
	srv := startServer(t, client.PublicKey())
	_, err := pinnedConnector(t, srv, client, newSigner(t).PublicKey()).Open(context.Background(), srv.host())
	if !errors.Is(err, ErrHostKey) {
		t.Fatalf("error = %v, want ErrHostKey", err)
	}
}

func TestSSHRejectsUnknownHost(t *testing.T) {
	client := newSigner(t)
	srv := startServer(t, client.PublicKey())
	other := knownhosts.Line([]string{"other.example:22"}, srv.hostKey.PublicKey())
	c, err := NewSSHConnector(SSHConfig{
		KnownHostsFiles: []string{writeKnownHosts(t, other)},
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(client)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(context.Background(), srv.host()); !errors.Is(err, ErrHostKey) {
		t.Fatalf("error = %v, want ErrHostKey", err)
	}
}

func TestSSHRunHonoursContext(t *testing.T) {
	client := newSigner(t)
	srv := startServer(t, client.PublicKey())
	e, err := pinnedConnector(t, srv, client, srv.hostKey.PublicKey()).Open(context.Background(), srv.host())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = e.Run(ctx, Command{Path: "sleep", Args: []string{"10"}})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want deadline exceeded", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("remote command was not stopped at the deadline")
	}
}

func TestSSHHandshakeHonoursContext(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	go func() {
		c, err := l.Accept()
		if err == nil {
			time.Sleep(3 * time.Second) // never speaks SSH
			_ = c.Close()
		}
	}()
	port := uint16(l.Addr().(*net.TCPAddr).Port) // #nosec G115 -- TCP ports fit in uint16.
	srv := &testServer{addr: "127.0.0.1", port: port}
	key := newSigner(t)
	c := pinnedConnector(t, srv, newSigner(t), key.PublicKey())
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := c.Open(ctx, srv.host()); err == nil {
		t.Fatal("handshake with a silent server succeeded")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("handshake ignored the context deadline")
	}
}

func TestSSHRunPassesStdinWithoutArgv(t *testing.T) {
	client := newSigner(t)
	srv := startServer(t, client.PublicKey())
	e, err := pinnedConnector(t, srv, client, srv.hostKey.PublicKey()).Open(context.Background(), srv.host())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = e.Close() }()
	in := []byte("line one\n'$(touch x)'\n")
	res, err := e.Run(context.Background(), Command{Path: "cat", Stdin: in})
	if err != nil {
		t.Fatal(err)
	}
	if string(res.Stdout) != string(in) || res.ExitCode != 0 {
		t.Fatalf("result = %q exit %d, want the input back", res.Stdout, res.ExitCode)
	}
	if _, err := e.Run(context.Background(), Command{Path: "cat", Stdin: make([]byte, MaxInput+1)}); !errors.Is(err, ErrInvalidCommand) {
		t.Fatalf("oversized stdin: error = %v, want ErrInvalidCommand", err)
	}
}

func TestSSHPingDetectsDeadConnection(t *testing.T) {
	client := newSigner(t)
	srv := startServer(t, client.PublicKey())
	e, err := pinnedConnector(t, srv, client, srv.hostKey.PublicKey()).Open(context.Background(), srv.host())
	if err != nil {
		t.Fatal(err)
	}
	p, ok := e.(Pinger)
	if !ok {
		t.Fatal("SSH executor does not implement Pinger")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := p.Ping(ctx); err != nil {
		t.Fatalf("ping on a live connection: %v", err)
	}
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p.Ping(ctx); err == nil {
		t.Fatal("ping on a closed connection succeeded")
	}
}
