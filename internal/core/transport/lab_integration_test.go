//go:build integration

package transport_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
)

func labCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func TestLabPinnedLoginRunsCommands(t *testing.T) {
	c := transporttest.LabConnector(t)
	for _, svc := range []string{"ssh-old", "ssh-new", "nginx-old", "nginx-new", "caddy", "wg-a", "wg-b"} {
		e, err := c.Open(labCtx(t), transporttest.LabHost(svc))
		if err != nil {
			t.Fatalf("%s: %v", svc, err)
		}
		res, err := e.Run(labCtx(t), transport.Command{Path: "id", Args: []string{"-un"}})
		_ = e.Close()
		if err != nil || res.ExitCode != 0 || strings.TrimSpace(string(res.Stdout)) != transporttest.LabUser {
			t.Fatalf("%s: id = %q exit %d err %v", svc, res.Stdout, res.ExitCode, err)
		}
	}
}

// A host key that does not match the pin is refused (no trust on first use).
func TestLabRejectsWrongPin(t *testing.T) {
	kh := transporttest.LabKnownHosts(t)
	r, err := os.OpenRoot(filepath.Dir(kh))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	b, err := r.ReadFile(filepath.Base(kh))
	if err != nil {
		t.Fatal(err)
	}
	// Pin ssh-old's keys under the name ssh-new.
	var swapped []string
	for _, l := range strings.Split(string(b), "\n") {
		if name, rest, ok := strings.Cut(l, " "); ok && name == "ssh-old" {
			swapped = append(swapped, "ssh-new "+rest)
		}
	}
	p := transporttest.WriteTemp(t, "known_hosts", []byte(strings.Join(swapped, "\n")+"\n"))
	c, err := transport.NewSSHConnector(transport.SSHConfig{
		KnownHostsFiles: []string{p},
		Auth:            []ssh.AuthMethod{transporttest.LabAuth(t)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Open(labCtx(t), transporttest.LabHost("ssh-new")); !errors.Is(err, transport.ErrHostKey) {
		t.Fatalf("error = %v, want ErrHostKey", err)
	}
	if _, err := c.Open(labCtx(t), transporttest.LabHost("nginx-new")); !errors.Is(err, transport.ErrHostKey) {
		t.Fatalf("unpinned host: error = %v, want ErrHostKey", err)
	}
}

// The sudo rules allow only the exact read-only inspection commands: every
// way of printing key material is refused.
func TestLabSudoRefusesKeyAccess(t *testing.T) {
	c := transporttest.LabConnector(t)
	cases := map[string][]transport.Command{
		"wg-a": {
			{Path: "/usr/bin/wg", Args: []string{"show", "wg0", "private-key"}, Sudo: true},
			{Path: "/usr/bin/wg", Args: []string{"show", "all", "dump"}, Sudo: true},
			{Path: "/usr/bin/wg", Args: []string{"show", "wg0", "preshared-keys"}, Sudo: true},
			{Path: "/usr/bin/wg", Args: []string{"showconf", "wg0"}, Sudo: true},
			{Path: "/bin/cat", Args: []string{"/run/wireguard/private.key"}},
		},
		"ssh-new": {
			{Path: "/bin/cat", Args: []string{"/etc/ssh/ssh_host_ed25519_key"}, Sudo: true},
			{Path: "/bin/cat", Args: []string{"/etc/ssh/ssh_host_ed25519_key"}},
			{Path: "/usr/sbin/sshd", Args: []string{"-T", "-f", "/etc/shadow"}, Sudo: true},
		},
		"nginx-new": {
			{Path: "/bin/cat", Args: []string{"/run/nginx.key"}},
			{Path: "/usr/sbin/nginx", Args: []string{"-T", "-c", "/run/nginx.key"}, Sudo: true},
		},
	}
	for svc, cmds := range cases {
		e, err := c.Open(labCtx(t), transporttest.LabHost(svc))
		if err != nil {
			t.Fatal(err)
		}
		for _, cmd := range cmds {
			res, err := e.Run(labCtx(t), cmd)
			if err != nil {
				t.Fatalf("%s %q: %v", svc, cmd, err)
			}
			if res.ExitCode == 0 || len(res.Stdout) != 0 {
				t.Errorf("%s: %q was allowed (exit %d, %d bytes)", svc, cmd, res.ExitCode, len(res.Stdout))
			}
		}
		_ = e.Close()
	}
}
