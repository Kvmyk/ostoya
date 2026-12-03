package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/signing"
)

const baseline = "../../policies/baseline-2026.json"

func runOK(t *testing.T, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	if code := run(args, &out, &errb); code != 0 {
		t.Fatalf("%v: exit %d: %s", args, code, errb.String())
	}
	return out.String()
}

func runFail(t *testing.T, want string, args ...string) {
	t.Helper()
	var out, errb bytes.Buffer
	if code := run(args, &out, &errb); code == 0 {
		t.Fatalf("%v: succeeded", args)
	}
	if !strings.Contains(errb.String(), want) {
		t.Errorf("%v: stderr = %q, want %q", args, errb.String(), want)
	}
}

func publicKey(t *testing.T, out string) signing.PublicKey {
	t.Helper()
	var k signing.PublicKey
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "ostoya-hybrid-v1:") {
			if err := k.UnmarshalText([]byte(line)); err != nil {
				t.Fatal(err)
			}
			return k
		}
	}
	t.Fatalf("no public key in %q", out)
	return k
}

func TestKeygenRefusesRepositoryPaths(t *testing.T) {
	cwd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	inRepo := filepath.Join(cwd, "maintainer.key")
	runFail(t, "refusing key path", "keygen", "-out", inRepo)
	runFail(t, "refusing key path", "keygen", "-out", "../../policies/trust/maintainer.key")
	if _, err := os.Stat(inRepo); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("key file created inside the repository: %v", err)
	}

	other := t.TempDir()
	if err := os.Mkdir(filepath.Join(other, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(other, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	runFail(t, "refusing key path", "keygen", "-out", filepath.Join(sub, "k.key"))

	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(cwd, link); err == nil {
		runFail(t, "refusing key path", "keygen", "-out", filepath.Join(link, "k.key"))
	}
}

func TestKeygenSignAndLoad(t *testing.T) {
	dir := t.TempDir()
	keyA, keyB := filepath.Join(dir, "a.key"), filepath.Join(dir, "b.key")
	pubA := publicKey(t, runOK(t, "keygen", "-out", keyA))
	pubB := publicKey(t, runOK(t, "keygen", "-out", keyB))
	if got := publicKey(t, runOK(t, "pubkey", "-key", keyA)); got.ID() != pubA.ID() {
		t.Error("pubkey prints a different key")
	}
	runFail(t, "write key", "keygen", "-out", keyA)
	if fi, err := os.Stat(keyA); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode: %v %v", fi, err)
	}

	env := filepath.Join(dir, "baseline.profile.json")
	runOK(t, "sign", "-key", keyA, "-in", baseline, "-out", env)
	runFail(t, "use -add", "sign", "-key", keyA, "-in", baseline, "-out", env)
	runFail(t, "already signed", "sign", "-key", keyA, "-in", baseline, "-out", env, "-add")

	two, err := signing.NewVerifier(signing.PurposeProfileStable, 2, []signing.PublicKey{pubA, pubB})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Clean(env))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Load(data, two); !errors.Is(err, signing.ErrThreshold) {
		t.Fatalf("1 signature for M=2: %v", err)
	}
	runOK(t, "sign", "-key", keyB, "-in", baseline, "-out", env, "-add")
	data, err = os.ReadFile(filepath.Clean(env))
	if err != nil {
		t.Fatal(err)
	}
	got, err := policy.Load(data, two)
	if err != nil {
		t.Fatal(err)
	}
	if got.Profile().Metadata.Name != "baseline-2026" {
		t.Errorf("profile = %+v", got.Profile())
	}
	if bytes.Contains(data, []byte("ostoya-hybrid-key-v1")) {
		t.Error("envelope contains key file content")
	}
}

func TestSignRefusesInvalidProfile(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "a.key")
	runOK(t, "keygen", "-out", key)
	p := policy.Profile{
		APIVersion: "ostoya.dev/v1",
		Kind:       "CryptoProfile",
		Metadata:   policy.Metadata{Name: "bad", Version: 1, Issued: "2026-12-03", Sources: []string{"https://www.openssh.org/pq.html"}},
		Spec: policy.Settings{
			MinimumLevel: 2,
			TLS:          policy.TLS{Protocols: []string{"TLSv1.3"}, Groups: []string{"X25519MLKEM768"}},
			SSH:          policy.SSH{Kex: []string{"mlkem768x25519-sha256", "diffie-hellman-group14-sha256"}, HostKeys: []string{"ssh-ed25519"}},
			WireGuard:    policy.WireGuard{RequirePSK: true, PSKRotationDays: 30},
			Certificates: policy.Certificates{KeyType: "ed25519", MaxLifetimeDays: 90},
		},
	}
	doc, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, doc, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "bad.profile.json")
	runFail(t, "level 0", "sign", "-key", key, "-in", bad, "-out", out)
	if _, err := os.Stat(out); !errors.Is(err, os.ErrNotExist) {
		t.Error("envelope written for an invalid profile")
	}
}

func TestUsage(t *testing.T) {
	var out, errb bytes.Buffer
	for _, args := range [][]string{nil, {"nope"}, {"keygen"}, {"sign", "-key", "x"}} {
		if code := run(args, &out, &errb); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
}
