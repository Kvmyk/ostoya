package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/Kvmyk/ostoya/internal/core/report"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
	"github.com/Kvmyk/ostoya/internal/crypto/level"
)

func levels(t *testing.T) level.Table {
	t.Helper()
	table, err := level.Default()
	if err != nil {
		t.Fatal(err)
	}
	return table
}

// Every token the TLS probe can emit must be in the level table.
func TestProbeTokensAreListed(t *testing.T) {
	table := levels(t)
	for _, g := range tlsGroups {
		if _, ok := table.Lookup(level.TLSGroup, g.String()); !ok {
			t.Errorf("group %s is not listed", g)
		}
	}
	for _, v := range tlsVersions {
		name := strings.Replace(tls.VersionName(v), "TLS ", "TLSv", 1)
		if _, ok := table.Lookup(level.TLSProto, name); !ok {
			t.Errorf("protocol %s is not listed", name)
		}
	}
	for _, s := range tls.CipherSuites() {
		if _, ok := table.Lookup(level.TLSCipher, s.Name); !ok {
			t.Errorf("cipher suite %s is not listed", s.Name)
		}
	}
	for _, s := range tls.InsecureCipherSuites() {
		if got, ok := table.Lookup(level.TLSCipher, s.Name); !ok || got != 0 {
			t.Errorf("insecure cipher suite %s = %d, listed %v", s.Name, got, ok)
		}
	}
}

// nginx reports ssl_ciphers in OpenSSL spelling.
func TestOpenSSLCipherNamesAreListed(t *testing.T) {
	table := levels(t)
	for want, names := range map[int]string{
		1: "ECDHE-ECDSA-AES128-GCM-SHA256 ECDHE-RSA-AES128-GCM-SHA256 ECDHE-ECDSA-AES256-GCM-SHA384 ECDHE-RSA-AES256-GCM-SHA384 " +
			"ECDHE-ECDSA-CHACHA20-POLY1305 ECDHE-RSA-CHACHA20-POLY1305 DHE-RSA-AES128-GCM-SHA256 DHE-RSA-AES256-GCM-SHA384 " +
			"DHE-RSA-CHACHA20-POLY1305 TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256",
		0: "ECDHE-ECDSA-AES128-SHA ECDHE-RSA-AES128-SHA ECDHE-ECDSA-AES256-SHA ECDHE-RSA-AES256-SHA " +
			"DHE-RSA-AES128-SHA DHE-RSA-AES256-SHA AES128-SHA AES256-SHA DES-CBC3-SHA RC4-SHA RC4-MD5",
	} {
		for _, name := range strings.Fields(names) {
			if got, ok := table.Lookup(level.TLSCipher, name); !ok || got != want {
				t.Errorf("%s = %d (listed %v), want %d", name, got, ok, want)
			}
		}
	}
}

// replay returns a fake host answering with output captured from the lab.
func replay(t *testing.T, plugin, dir string, files map[string]transport.Command) *transporttest.Fake {
	t.Helper()
	f := &transporttest.Fake{Responses: map[string]transport.Result{}}
	for file, command := range files {
		b, err := os.ReadFile(filepath.Join("../../internal/crypto/plugins", plugin, "testdata", dir, file)) // #nosec G304 -- test fixture
		if err != nil {
			t.Fatal(err)
		}
		r := transport.Result{Stdout: b}
		if strings.HasSuffix(file, ".stderr") {
			r = transport.Result{Stderr: b}
		}
		f.Responses[command.String()] = r
	}
	return f
}

func command(path string, args ...string) transport.Command {
	return transport.Command{Path: path, Args: args}
}

func sudo(path string, args ...string) transport.Command {
	return transport.Command{Path: path, Args: args, Sudo: true}
}

func labFixtures(t *testing.T) map[string]*transporttest.Fake {
	t.Helper()
	fakes := map[string]*transporttest.Fake{}
	for _, dir := range []string{"ssh-old", "ssh-new"} {
		files := map[string]transport.Command{
			"sshd-V.stderr": command("/usr/sbin/sshd", "-V"),
			"sshd-T.stdout": sudo("/usr/sbin/sshd", "-T"),
		}
		for _, q := range []string{"kex", "cipher", "mac", "key-sig"} {
			files["ssh-Q-"+q+".stdout"] = command("/usr/bin/ssh", "-Q", q)
		}
		for _, k := range []string{"ed25519", "ecdsa", "rsa"} {
			files["keygen-"+k+".stdout"] = command("/usr/bin/ssh-keygen", "-lf", "/etc/ssh/ssh_host_"+k+"_key.pub")
		}
		fakes[dir] = replay(t, "sshd", dir, files)
	}
	for _, dir := range []string{"nginx-old", "nginx-new"} {
		fakes[dir] = replay(t, "nginx", dir, map[string]transport.Command{
			"nginx-V.stderr":     command("/usr/sbin/nginx", "-V"),
			"nginx-T.stdout":     sudo("/usr/sbin/nginx", "-T"),
			"x509-pubkey.stdout": command("/usr/bin/openssl", "x509", "-noout", "-pubkey", "-in", "/run/nginx.crt"),
		})
	}
	fakes["caddy"] = replay(t, "caddy", "caddy", map[string]transport.Command{
		"caddy-version.stdout":    command("/usr/bin/caddy", "version"),
		"caddy-build-info.stdout": command("/usr/bin/caddy", "build-info"),
		"caddy-adapt.stdout":      command("/usr/bin/caddy", "adapt", "--config", "/etc/caddy/Caddyfile"),
	})
	for _, dir := range []string{"wg-a", "wg-b"} {
		fakes[dir] = replay(t, "wireguard", dir, map[string]transport.Command{
			"wg-version.stdout": command("/usr/bin/wg", "--version"),
			"wg-show.stdout":    sudo("/usr/bin/wg", "show"),
		})
	}
	return fakes
}

func fakeSSH(c transport.Connector) sshInspector {
	return sshInspector{connect: func(credentials) (transport.Connector, error) { return c, nil }}
}

// The real plugins, replayed on lab output, emit only listed tokens and pass
// report validation.
func TestInspectionOfLabOutput(t *testing.T) {
	want := map[string]struct {
		service  string
		level    int
		assessed bool
	}{
		"ssh-old":   {"sshd", 0, true},
		"ssh-new":   {"sshd", 2, true},
		"nginx-old": {"nginx", 0, false},
		"nginx-new": {"nginx", 0, false},
		"caddy":     {"caddy", 0, false},
		"wg-a":      {"wireguard", 1, true},
		"wg-b":      {"wireguard", 1, true},
	}
	table := levels(t)
	for name, fake := range labFixtures(t) {
		t.Run(name, func(t *testing.T) {
			states, err := fakeSSH(fake).Inspect(context.Background(), transport.Host{ID: name, Address: name, User: "ostoya"}, credentials{})
			if err != nil {
				t.Fatal(err)
			}
			if len(states) != 1 || states[0].Service != want[name].service {
				t.Fatalf("states = %+v", states)
			}
			result, err := table.Classify(states[0])
			if result.Level != want[name].level || result.Assessed != want[name].assessed {
				t.Errorf("level = %d, assessed = %v (%v)", result.Level, result.Assessed, err)
			}
			for _, v := range result.Algorithms {
				if v.Status == level.Unknown {
					t.Errorf("%s is not listed", v.Algorithm)
				}
			}
			if _, err := report.New(report.Input{Table: table, Observations: []report.Observation{{State: states[0], Source: report.SourceInspect}}}); err != nil {
				t.Error(err)
			}
		})
	}
}

func TestWireGuardKeysBecomeFingerprints(t *testing.T) {
	states, err := fakeSSH(labFixtures(t)["wg-a"]).Inspect(context.Background(), transport.Host{ID: "wg-a"}, credentials{})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString("84FffrQgqDhjG4LdRz7uWkDXd8H9W2yriGLOZuCxujE=")
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	want := []string{"SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])}
	if !slices.Equal(states[0].PublicFingerprints, want) {
		t.Errorf("fingerprints = %q, want %q", states[0].PublicFingerprints, want)
	}
}

func TestInspectionFailures(t *testing.T) {
	// A host where sshd cannot be inspected keeps the other services.
	fake := labFixtures(t)["caddy"]
	fake.Responses[command("/usr/sbin/sshd", "-V").String()] = transport.Result{Stderr: []byte("OpenSSH_10.0p2, OpenSSL 3.5.9\n")}
	states, err := fakeSSH(fake).Inspect(context.Background(), transport.Host{ID: "caddy"}, credentials{})
	if err == nil || !strings.Contains(err.Error(), "sshd") || len(states) != 1 || states[0].Service != "caddy" {
		t.Errorf("states = %+v, error = %v", states, err)
	}
	// An unreachable host is reported once, not once per plugin.
	down := &transporttest.Fake{OpenErr: io.ErrUnexpectedEOF}
	states, err = fakeSSH(down).Inspect(context.Background(), transport.Host{ID: "down"}, credentials{})
	if err == nil || len(states) != 0 || strings.Count(err.Error(), "unexpected EOF") != 1 {
		t.Errorf("states = %+v, error = %v", states, err)
	}
}

func TestSSHConnectorCredentials(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := ssh.MarshalPrivateKey(key, "test")
	if err != nil {
		t.Fatal(err)
	}
	locked, err := ssh.MarshalPrivateKeyWithPassphrase(key, "test", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	write := func(data []byte) string { return transporttest.WriteTemp(t, "f", data) }
	known := write([]byte("host.test " + string(ssh.MarshalAuthorizedKey(pub))))
	identity := write(pem.EncodeToMemory(plain))
	if _, err := sshConnector(credentials{IdentityFile: identity, KnownHostsFile: known}); err != nil {
		t.Fatal(err)
	}
	const body = "FAKEsecretBODY0000"
	for name, c := range map[string]credentials{
		"missing identity":    {IdentityFile: identity + ".none", KnownHostsFile: known},
		"garbage identity":    {IdentityFile: write([]byte(body)), KnownHostsFile: known},
		"passphrase":          {IdentityFile: write(pem.EncodeToMemory(locked)), KnownHostsFile: known},
		"missing known hosts": {IdentityFile: identity, KnownHostsFile: known + ".none"},
		"swapped files":       {IdentityFile: identity, KnownHostsFile: identity},
	} {
		_, err := sshConnector(c)
		if err == nil {
			t.Errorf("%s accepted", name)
			continue
		}
		msg := report.SanitizeMessage(err.Error())
		if strings.Contains(msg, body) || strings.Contains(msg, strings.Split(string(pem.EncodeToMemory(plain)), "\n")[1]) {
			t.Errorf("%s: error quotes the file: %s", name, msg)
		}
	}
}

// kexinit builds the unencrypted first packet of an SSH server.
func kexinit(lists ...string) []byte {
	body := append([]byte{20}, make([]byte, 16)...)
	for _, l := range lists {
		body = binary.BigEndian.AppendUint32(body, uint32(len(l))) // #nosec G115 -- short test strings
		body = append(body, l...)
	}
	body = append(body, 0, 0, 0, 0, 0)
	pad := 8 - (len(body)+5)%8
	if pad < 4 {
		pad += 8
	}
	out := binary.BigEndian.AppendUint32(nil, uint32(1+len(body)+pad)) // #nosec G115 -- short test packet
	out = append(out, byte(pad))                                       // #nosec G115 -- below 16
	out = append(out, body...)
	return append(out, make([]byte, pad)...)
}

func port(t *testing.T, address string) target {
	t.Helper()
	host, p, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil {
		t.Fatal(err)
	}
	return target{Host: host, Port: uint16(n)}
}

func TestNetProberSSH(t *testing.T) {
	var lc net.ListenConfig
	l, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer func() { _ = c.Close() }()
		packet := kexinit("mlkem768x25519-sha256,curve25519-sha256,kex-strict-s-v00@openssh.com", "ssh-ed25519",
			"aes256-gcm@openssh.com", "aes256-gcm@openssh.com", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", "")
		_, _ = c.Write(append([]byte("SSH-2.0-Test\r\n"), packet...))
		_, _ = io.Copy(io.Discard, c)
	}()
	tg := port(t, l.Addr().String())
	tg.Kind = "ssh"
	state, err := netProber{}.Probe(t.Context(), tg)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	result, err := levels(t).Classify(state)
	if err != nil || result.Level != 2 || state.Service != "ssh" || state.Version != "SSH-2.0-Test" {
		t.Errorf("state = %+v, level = %d, error = %v", state, result.Level, err)
	}
}

func TestNetProberTLS(t *testing.T) {
	server := httptest.NewUnstartedServer(nil)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.CurveP256}}
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	tg := port(t, server.Listener.Addr().String())
	tg.Kind = "tls"

	state, err := netProber{roots: roots}.Probe(t.Context(), tg)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"tls-proto:TLSv1.2", "tls-proto:TLSv1.3", "tls-group:X25519MLKEM768", "tls-group:CurveP256"} {
		if !slices.Contains(state.Algorithms, want) {
			t.Errorf("algorithms lack %s: %q", want, state.Algorithms)
		}
	}
	result, err := levels(t).Classify(state)
	if err != nil || result.Level != 2 || result.WeakestAccepted != 1 {
		t.Errorf("level = %d/%d, error = %v: %+v", result.Level, result.WeakestAccepted, err, result.Algorithms)
	}

	// An untrusted certificate must not look like a scanned service.
	if state, err := (netProber{roots: x509.NewCertPool()}).Probe(t.Context(), tg); err == nil {
		t.Errorf("untrusted server accepted: %+v", state)
	}
	if _, err := (netProber{}).Probe(t.Context(), target{Kind: "other"}); err == nil {
		t.Error("unknown kind accepted")
	}
}
