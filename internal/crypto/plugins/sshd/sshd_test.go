package sshd

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	pt "github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/plugintest"
)

var host = transport.Host{ID: "lab", Address: "ssh-new", User: "ostoya"}

func cmd(path string, sudo bool, args ...string) transport.Command {
	return transport.Command{Path: path, Args: args, Sudo: sudo}
}

// labFake replays output captured from the lab container named dir.
func labFake(t *testing.T, dir string) *transporttest.Fake {
	fx := []pt.Fixture{
		{Command: cmd("/usr/sbin/sshd", false, "-V"), File: "sshd-V.stderr"},
		{Command: cmd("/usr/sbin/sshd", true, "-T"), File: "sshd-T.stdout"},
	}
	for _, q := range []string{"kex", "cipher", "mac", "key-sig"} {
		fx = append(fx, pt.Fixture{Command: cmd("/usr/bin/ssh", false, "-Q", q), File: "ssh-Q-" + q + ".stdout"})
	}
	for _, k := range []string{"ed25519", "ecdsa", "rsa"} {
		fx = append(fx, pt.Fixture{
			Command: cmd("/usr/bin/ssh-keygen", false, "-lf", "/etc/ssh/ssh_host_"+k+"_key.pub"),
			File:    "keygen-" + k + ".stdout",
		})
	}
	return pt.Fake(t, "testdata/"+dir, fx)
}

func TestInspectSSHNew(t *testing.T) {
	st, err := New(labFake(t, "ssh-new")).Inspect(context.Background(), host)
	if err != nil {
		t.Fatal(err)
	}
	if st.HostID != "lab" || st.Service != "sshd" || st.Version != "OpenSSH_10.0p2; OpenSSL 3.5.9" {
		t.Fatalf("identity = %q %q %q", st.HostID, st.Service, st.Version)
	}
	if st.Level != 0 {
		t.Fatalf("Level = %d; only the classifier sets it", st.Level)
	}
	for _, want := range []string{
		"ssh-kex:mlkem768x25519-sha256", "ssh-kex:sntrup761x25519-sha512", "ssh-kex:curve25519-sha256",
		"ssh-cipher:chacha20-poly1305@openssh.com", "ssh-mac:hmac-sha1",
		"ssh-hostkey:ssh-ed25519:256", "ssh-hostkey:ecdsa-sha2-nistp256:256",
		"ssh-hostkey:rsa-sha2-512:3072", "ssh-hostkey:rsa-sha2-256:3072",
	} {
		if !pt.Contains(st.Algorithms, want) {
			t.Errorf("Algorithms lacks %s: %q", want, st.Algorithms)
		}
	}
	for _, absent := range []string{"ssh-hostkey:ecdsa-sha2-nistp384:256", "ssh-kex:diffie-hellman-group14-sha256"} {
		if pt.Contains(st.Algorithms, absent) {
			t.Errorf("Algorithms has %s", absent)
		}
	}
	if pt.HasPrefix(st.Algorithms, "ssh-hostkey:ssh-ed25519-cert") || pt.HasPrefix(st.Algorithms, "ssh-hostkey:sk-") {
		t.Errorf("Algorithms lists host key algorithms without a matching key: %q", st.Algorithms)
	}
	for _, want := range []string{"ssh-kex:mlkem768x25519-sha256", "ssh-kex:diffie-hellman-group1-sha1", "ssh-cipher:aes256-gcm@openssh.com", "ssh-hostkey:rsa-sha2-512"} {
		if !pt.Contains(st.SupportedAlgorithms, want) {
			t.Errorf("SupportedAlgorithms lacks %s", want)
		}
	}
	if len(st.PublicFingerprints) != 3 {
		t.Fatalf("fingerprints = %q", st.PublicFingerprints)
	}
	for _, fp := range st.PublicFingerprints {
		if !strings.HasPrefix(fp, "SHA256:") {
			t.Errorf("fingerprint %q", fp)
		}
	}
}

func TestInspectSSHOld(t *testing.T) {
	st, err := New(labFake(t, "ssh-old")).Inspect(context.Background(), host)
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != "OpenSSH_9.2; OpenSSL 3.0.22" {
		t.Fatalf("Version = %q", st.Version)
	}
	if pt.HasPrefix(st.Algorithms, "ssh-kex:mlkem") || pt.HasPrefix(st.SupportedAlgorithms, "ssh-kex:mlkem") {
		t.Fatal("OpenSSH 9.2 reported with ML-KEM")
	}
	for _, want := range []string{"ssh-kex:sntrup761x25519-sha512@openssh.com", "ssh-kex:diffie-hellman-group14-sha256"} {
		if !pt.Contains(st.Algorithms, want) {
			t.Errorf("Algorithms lacks %s", want)
		}
	}
}

func TestDetect(t *testing.T) {
	ok, err := New(labFake(t, "ssh-new")).Detect(context.Background(), host)
	if err != nil || !ok {
		t.Fatalf("Detect = %v, %v; want true", ok, err)
	}
	ok, err = New(&transporttest.Fake{}).Detect(context.Background(), host)
	if err != nil || ok {
		t.Fatalf("Detect without sshd = %v, %v; want false", ok, err)
	}
}

// Invariant 2: private host keys are never read. Only sshd -T runs with
// sudo, and ssh-keygen only receives ".pub" paths.
func TestCommandsNeverTouchPrivateKeys(t *testing.T) {
	f := labFake(t, "ssh-new")
	if _, err := New(f).Inspect(context.Background(), host); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Calls() {
		if c.Sudo && c.String() != "sudo -n -- /usr/sbin/sshd -T" {
			t.Errorf("unexpected privileged command %q", c)
		}
		for _, a := range c.Args {
			if strings.Contains(a, "ssh_host_") && !strings.HasSuffix(a, ".pub") {
				t.Errorf("command %q references a private host key", c)
			}
		}
	}
}

func TestUnsafeHostKeyPathIsNotPassed(t *testing.T) {
	f := labFake(t, "ssh-new")
	k := cmd("/usr/sbin/sshd", true, "-T").String()
	r := f.Responses[k]
	r.Stdout = append(append([]byte{}, r.Stdout...), "hostkey /etc/ssh/x;touch /tmp/pwned\nhostkey ../etc/shadow\n"...)
	f.Responses[k] = r
	if _, err := New(f).Inspect(context.Background(), host); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Calls() {
		if strings.Contains(c.String(), "pwned") || strings.Contains(c.String(), "shadow") {
			t.Errorf("unsafe path passed: %q", c)
		}
	}
}

func TestNoPrivateKeyMaterialInStateOrErrors(t *testing.T) {
	f := labFake(t, "ssh-new")
	pt.PoisonOutputs(f)
	st, err := New(f).Inspect(context.Background(), host)
	pt.AssertNoKeyMaterial(t, st, err)

	k := cmd("/usr/sbin/sshd", true, "-T").String()
	r := f.Responses[k]
	r.ExitCode = 1
	f.Responses[k] = r
	st, err = New(f).Inspect(context.Background(), host)
	if err == nil {
		t.Fatal("failing sshd -T was accepted")
	}
	pt.AssertNoKeyMaterial(t, st, err)
}

func TestLaterStagesNotImplemented(t *testing.T) {
	p := New(&transporttest.Fake{})
	if _, err := p.Plan(context.Background(), inventory.State{}, policy.Profile{}); !errors.Is(err, plugins.ErrNotImplemented) {
		t.Errorf("Plan error = %v", err)
	}
	if _, err := p.Apply(context.Background(), host, plan.Change{}); !errors.Is(err, plugins.ErrNotImplemented) {
		t.Errorf("Apply error = %v", err)
	}
	if err := p.Verify(context.Background(), host, plan.Change{}); !errors.Is(err, plugins.ErrNotImplemented) {
		t.Errorf("Verify error = %v", err)
	}
	if err := p.Rollback(context.Background(), host, apply.Applied{}); !errors.Is(err, plugins.ErrNotImplemented) {
		t.Errorf("Rollback error = %v", err)
	}
}

func FuzzParsers(f *testing.F) {
	f.Add([]byte("kexalgorithms a,b\nhostkey /etc/ssh/k\n"), []byte("256 SHA256:x c (ED25519)\n"))
	f.Fuzz(func(_ *testing.T, cfg, keygen []byte) {
		c := parseConfig(cfg)
		k, _ := parseKeygen(keygen)
		_ = effectiveHostKeyAlgorithms(c.hostKeyAlgorithms, []hostKey{k})
		_, _, _ = parseVersion(cfg)
	})
}
