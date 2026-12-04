package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"strconv"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// DefaultHandshakeTimeout bounds the TCP connect and SSH handshake when the
// configuration does not set one.
const DefaultHandshakeTimeout = 15 * time.Second

// SSHConfig configures SSH access. Host keys must be pinned in OpenSSH
// known_hosts files; unknown hosts are refused and there is no
// trust-on-first-use.
type SSHConfig struct {
	KnownHostsFiles  []string
	Auth             []ssh.AuthMethod
	HandshakeTimeout time.Duration
}

// SSHConnector opens SSH executors with strict host key pinning.
type SSHConnector struct {
	auth     []ssh.AuthMethod
	timeout  time.Duration
	callback ssh.HostKeyCallback
}

// NewSSHConnector loads the known_hosts files once.
func NewSSHConnector(cfg SSHConfig) (*SSHConnector, error) {
	if len(cfg.KnownHostsFiles) == 0 {
		return nil, fmt.Errorf("%w: no known_hosts file configured", ErrHostKey)
	}
	if len(cfg.Auth) == 0 {
		return nil, errors.New("transport: no SSH authentication method configured")
	}
	cb, err := knownhosts.New(cfg.KnownHostsFiles...)
	if err != nil {
		return nil, fmt.Errorf("transport: load known_hosts: %w", err)
	}
	timeout := cfg.HandshakeTimeout
	if timeout <= 0 {
		timeout = DefaultHandshakeTimeout
	}
	return &SSHConnector{auth: cfg.Auth, timeout: timeout, callback: cb}, nil
}

// Open connects to h and verifies its host key against the pins.
func (s *SSHConnector) Open(ctx context.Context, h Host) (Executor, error) {
	if h.Address == "" || h.User == "" {
		return nil, errors.New("transport: SSH host needs an address and a user")
	}
	port := h.Port
	if port == 0 {
		port = 22
	}
	addr := net.JoinHostPort(h.Address, strconv.Itoa(int(port)))
	algos, err := s.pinnedAlgorithms(addr, port)
	if err != nil {
		return nil, err
	}
	cfg := &ssh.ClientConfig{
		User: h.User,
		Auth: s.auth,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if err := s.callback(hostname, remote, key); err != nil {
				return fmt.Errorf("%w: %s: %w", ErrHostKey, hostname, err)
			}
			return nil
		},
		HostKeyAlgorithms: algos,
	}

	deadline := time.Now().Add(s.timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	dctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(dctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("transport: dial %s: %w", addr, err)
	}
	stop := context.AfterFunc(dctx, func() { _ = conn.Close() })
	if err := conn.SetDeadline(deadline); err != nil {
		stop()
		_ = conn.Close()
		return nil, fmt.Errorf("transport: set deadline: %w", err)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if !stop() {
		if err == nil {
			_ = c.Close()
		}
		return nil, fmt.Errorf("transport: SSH handshake with %s: %w", addr, dctx.Err())
	}
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("transport: SSH handshake with %s: %w", addr, err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("transport: clear deadline: %w", err)
	}
	return &sshExecutor{client: ssh.NewClient(c, chans, reqs)}, nil
}

// pinnedAlgorithms asks the known_hosts database which key types are pinned
// for addr, so the handshake negotiates only those. It queries the callback
// with a random key that cannot match; the resulting error lists the pins.
func (s *SSHConnector) pinnedAlgorithms(addr string, port uint16) ([]string, error) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("transport: probe key: %w", err)
	}
	probe, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("transport: probe key: %w", err)
	}
	cbErr := s.callback(addr, &net.TCPAddr{IP: net.IPv4zero, Port: int(port)}, probe)
	var keyErr *knownhosts.KeyError
	if !errors.As(cbErr, &keyErr) || len(keyErr.Want) == 0 {
		return nil, fmt.Errorf("%w: no pinned host key for %s", ErrHostKey, addr)
	}
	var algos []string
	seen := map[string]bool{}
	add := func(a string) {
		if !seen[a] {
			seen[a] = true
			algos = append(algos, a)
		}
	}
	for _, k := range keyErr.Want {
		switch t := k.Key.Type(); t {
		case ssh.KeyAlgoRSA:
			// Pinned RSA keys are verified with SHA-2 signatures only.
			add(ssh.KeyAlgoRSASHA512)
			add(ssh.KeyAlgoRSASHA256)
		default:
			add(t)
		}
	}
	return algos, nil
}

type sshExecutor struct {
	client *ssh.Client
}

func (e *sshExecutor) Close() error { return e.client.Close() }

// Ping sends an OpenSSH keepalive global request and waits for any reply. A
// server that refuses the request still proves the connection is alive. If
// the context ends first, the connection is closed, because a reply that does
// not arrive in time means it cannot be trusted any more.
func (e *sshExecutor) Ping(ctx context.Context) error {
	ctx, cancel := withDefaultTimeout(ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, _, err := e.client.SendRequest("keepalive@openssh.com", true, nil)
		done <- err
	}()
	select {
	case <-ctx.Done():
		_ = e.client.Close()
		return fmt.Errorf("transport: ping: %w", ctx.Err())
	case err := <-done:
		if err != nil {
			return fmt.Errorf("transport: ping: %w", err)
		}
		return nil
	}
}

// Run sends the quoted argument vector as the SSH exec request. The remote
// account must use a POSIX login shell.
func (e *sshExecutor) Run(ctx context.Context, c Command) (Result, error) {
	line, err := remoteCommandLine(c)
	if err != nil {
		return Result{}, err
	}
	ctx, cancel := withDefaultTimeout(ctx)
	defer cancel()

	type opened struct {
		s   *ssh.Session
		err error
	}
	ch := make(chan opened, 1)
	go func() {
		s, err := e.client.NewSession()
		ch <- opened{s, err}
	}()
	var sess *ssh.Session
	select {
	case <-ctx.Done():
		_ = e.client.Close()
		return Result{}, fmt.Errorf("transport: open session: %w", ctx.Err())
	case o := <-ch:
		if o.err != nil {
			return Result{}, fmt.Errorf("transport: open session: %w", o.err)
		}
		sess = o.s
	}
	defer func() { _ = sess.Close() }()

	if c.Stdin != nil {
		// The session sends EOF once the reader is drained.
		sess.Stdin = bytes.NewReader(c.Stdin)
	}
	var stdout, stderr limitedBuffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	if err := sess.Start(line); err != nil {
		return Result{}, fmt.Errorf("transport: start %s: %w", c.Path, err)
	}
	var waitErr error
	done := make(chan struct{})
	go func() {
		waitErr = sess.Wait()
		close(done)
	}()
	select {
	case <-ctx.Done():
		_ = sess.Signal(ssh.SIGKILL)
		_ = sess.Close()
		<-done
		return Result{}, fmt.Errorf("transport: run %s: %w", c.Path, ctx.Err())
	case <-done:
	}
	if stdout.overflow || stderr.overflow {
		return Result{}, fmt.Errorf("transport: run %s: %w", c.Path, ErrOutputTooLarge)
	}
	res := Result{Stdout: stdout.buf, Stderr: stderr.buf}
	var exitErr *ssh.ExitError
	switch {
	case waitErr == nil:
	case errors.As(waitErr, &exitErr):
		res.ExitCode = exitErr.ExitStatus()
	default:
		return Result{}, fmt.Errorf("transport: run %s: %w", c.Path, waitErr)
	}
	return res, nil
}
