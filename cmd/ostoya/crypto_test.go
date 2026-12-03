package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
)

type fakeProber func(context.Context, target) (inventory.State, error)

func (f fakeProber) Probe(ctx context.Context, t target) (inventory.State, error) { return f(ctx, t) }

type fakeInspector func(context.Context, transport.Host, credentials) ([]inventory.State, error)

func (f fakeInspector) Inspect(ctx context.Context, h transport.Host, c credentials) ([]inventory.State, error) {
	return f(ctx, h, c)
}

func fakes() scanDeps {
	return scanDeps{
		prober: fakeProber(func(_ context.Context, t target) (inventory.State, error) {
			return inventory.State{Algorithms: []string{"ssh-kex:mlkem768x25519-sha256", "ssh-kex:curve25519-sha256"}}, nil
		}),
		inspector: fakeInspector(func(context.Context, transport.Host, credentials) ([]inventory.State, error) {
			return []inventory.State{{Service: "wireguard", Algorithms: []string{"wg-psk:absent"}}}, nil
		}),
		now: func() time.Time { return time.Date(2026, 12, 3, 0, 0, 0, 0, time.UTC) },
	}
}

func scan(deps scanDeps, args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = runWith(context.Background(), deps, append([]string{"crypto", "scan"}, args...), &out, &errOut)
	return code, out.String(), errOut.String()
}

type scanned struct {
	Assets []struct {
		HostID, Service, Source string
		Level                   int
	}
	Errors []struct{ Target, Message string }
}

func decode(t *testing.T, s string) scanned {
	t.Helper()
	var doc scanned
	if err := json.Unmarshal([]byte(s), &doc); err != nil {
		t.Fatalf("%v: %q", err, s)
	}
	return doc
}

func TestScanProbesAndInspects(t *testing.T) {
	deps := fakes()
	var targets []target
	var hosts []transport.Host
	var creds credentials
	probe, inspect := deps.prober, deps.inspector
	deps.prober = fakeProber(func(ctx context.Context, tg target) (inventory.State, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("probe without a deadline")
		}
		targets = append(targets, tg)
		return probe.Probe(ctx, tg)
	})
	deps.inspector = fakeInspector(func(ctx context.Context, h transport.Host, c credentials) ([]inventory.State, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("inspection without a deadline")
		}
		hosts, creds = append(hosts, h), c
		return inspect.Inspect(ctx, h, c)
	})
	code, stdout, stderr := scan(deps, "--target", "ssh=a.lab", "--target", "tls=[::1]:8443",
		"--inspect", "ostoya@b.lab", "--identity", "id", "--known-hosts", "kh")
	if code != 0 || stderr != "" {
		t.Fatalf("code = %d, stderr = %q", code, stderr)
	}
	wantTargets := []target{{Kind: "ssh", Host: "a.lab", Port: 22}, {Kind: "tls", Host: "::1", Port: 8443}}
	if len(targets) != 2 || targets[0] != wantTargets[0] || targets[1] != wantTargets[1] {
		t.Errorf("targets = %+v", targets)
	}
	if len(hosts) != 1 || hosts[0] != (transport.Host{ID: "b.lab:22", Address: "b.lab", Port: 22, User: "ostoya"}) {
		t.Errorf("hosts = %+v", hosts)
	}
	if creds != (credentials{IdentityFile: "id", KnownHostsFile: "kh"}) {
		t.Errorf("credentials = %+v", creds)
	}
	var got []string
	for _, a := range decode(t, stdout).Assets {
		got = append(got, strings.Join([]string{a.HostID, a.Service, a.Source}, " "))
	}
	want := "[::1]:8443 tls probe|a.lab:22 ssh probe|b.lab:22 wireguard inspect"
	if strings.Join(got, "|") != want {
		t.Errorf("assets = %q, want %q", strings.Join(got, "|"), want)
	}
}

func TestScanFormats(t *testing.T) {
	for format, want := range map[string]string{"json": `"CryptoScanReport"`, "cbom": `"CycloneDX"`, "sarif": `"2.1.0"`} {
		code, stdout, _ := scan(fakes(), "--target", "ssh=a", "--format", format)
		if code != 0 || !strings.Contains(stdout, want) {
			t.Errorf("%s: code %d, output %q", format, code, stdout)
		}
	}
}

func TestScanUsageErrors(t *testing.T) {
	inspect := []string{"--identity", "id", "--known-hosts", "kh"}
	cases := map[string][]string{
		"nothing to scan":     {},
		"unknown format":      {"--target", "ssh=a", "--format", "xml"},
		"unknown kind":        {"--target", "ftp=a"},
		"no kind":             {"--target", "a:22"},
		"no host":             {"--target", "ssh=:22"},
		"bad port":            {"--target", "ssh=a:70000"},
		"zero port":           {"--target", "ssh=a:0"},
		"option as host":      {"--target", "ssh=-oProxyCommand"},
		"shell characters":    {"--target", "ssh=a;id"},
		"positional argument": {"--target", "ssh=a", "extra"},
		"zero timeout":        {"--target", "ssh=a", "--timeout", "0s"},
		"unknown flag":        {"--target", "ssh=a", "--apply"},
		"no identity":         {"--inspect", "ostoya@a", "--known-hosts", "kh"},
		"no known hosts":      {"--inspect", "ostoya@a", "--identity", "id"},
		"no user":             append([]string{"--inspect", "a"}, inspect...),
		"root login":          append([]string{"--inspect", "root@a"}, inspect...),
		"bad user":            append([]string{"--inspect", "-x@a"}, inspect...),
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			deps := fakes()
			deps.prober = fakeProber(func(context.Context, target) (inventory.State, error) {
				t.Error("probed despite a usage error")
				return inventory.State{}, nil
			})
			code, stdout, stderr := scan(deps, args...)
			if code != 2 || stdout != "" || stderr == "" {
				t.Errorf("code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
			}
		})
	}
}

func TestScanHelp(t *testing.T) {
	code, stdout, _ := scan(fakes(), "--help")
	if code != 0 || !strings.Contains(stdout, "--target") {
		t.Errorf("code = %d, stdout = %q", code, stdout)
	}
}

func TestScanPartialFailureStillWritesReport(t *testing.T) {
	deps := fakes()
	probe := deps.prober
	deps.prober = fakeProber(func(ctx context.Context, tg target) (inventory.State, error) {
		if tg.Host == "down" {
			return inventory.State{}, errors.New("connection refused\x1b[2J")
		}
		return probe.Probe(ctx, tg)
	})
	deps.inspector = fakeInspector(func(context.Context, transport.Host, credentials) ([]inventory.State, error) {
		return []inventory.State{{Service: "sshd", Algorithms: []string{"ssh-kex:curve25519-sha256"}}}, errors.New("wg: permission denied")
	})
	code, stdout, stderr := scan(deps, "--target", "ssh=up", "--target", "ssh=down",
		"--inspect", "ostoya@b", "--identity", "id", "--known-hosts", "kh")
	doc := decode(t, stdout)
	if code != 1 || len(doc.Assets) != 2 || len(doc.Errors) != 2 {
		t.Fatalf("code = %d, report = %+v", code, doc)
	}
	if !strings.Contains(stderr, "connection refused") || strings.Contains(stderr, "\x1b") {
		t.Errorf("stderr = %q", stderr)
	}
}

func TestScanTimeout(t *testing.T) {
	deps := fakes()
	deps.prober = fakeProber(func(ctx context.Context, _ target) (inventory.State, error) {
		<-ctx.Done()
		return inventory.State{}, ctx.Err()
	})
	code, stdout, _ := scan(deps, "--target", "ssh=a", "--timeout", "10ms")
	if code != 1 || len(decode(t, stdout).Errors) != 1 {
		t.Errorf("code = %d, stdout = %q", code, stdout)
	}
}

// The real dependencies never make a target that cannot be reached look
// scanned.
func TestScanDefaultsUnreachable(t *testing.T) {
	code, stdout, stderr := scan(defaultDeps(), "--target", "ssh=127.0.0.1:1", "--target", "tls=127.0.0.1:1", "--timeout", "5s")
	doc := decode(t, stdout)
	if code != 1 || len(doc.Assets) != 0 || len(doc.Errors) != 2 || stderr == "" {
		t.Errorf("code = %d, report = %+v, stderr = %q", code, doc, stderr)
	}
}

func TestScanWritesOutFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	if err := os.WriteFile(path, []byte("old"), 0o644); err != nil { // #nosec G306 -- test fixture
		t.Fatal(err)
	}
	code, stdout, stderr := scan(fakes(), "--target", "ssh=a", "--out", path)
	if code != 0 || stdout != "" {
		t.Fatalf("code = %d, stdout = %q, stderr = %q", code, stdout, stderr)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- test directory
	if err != nil {
		t.Fatal(err)
	}
	decode(t, string(b))
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", info.Mode())
	}
	assertOnlyFile(t, dir, "report.json")
}

func TestScanOutFailure(t *testing.T) {
	dir := t.TempDir()
	code, _, stderr := scan(fakes(), "--target", "ssh=a", "--out", filepath.Join(dir, "missing", "r.json"))
	if code != 1 || stderr == "" {
		t.Errorf("code = %d, stderr = %q", code, stderr)
	}
	var errOut bytes.Buffer
	if code := runWith(context.Background(), fakes(), []string{"crypto", "scan", "--target", "ssh=a"}, failingWriter{}, &errOut); code != 1 {
		t.Errorf("failing stdout: code = %d", code)
	}
}

// Invariant 2: key material returned by a probe or inspection reaches neither
// the terminal nor the report file.
func TestInvariantScanNeverEmitsPrivateKeys(t *testing.T) {
	const body = "FAKEsecretBODY0000"
	secret := strings.Repeat("-", 5) + "BEGIN OPENSSH PRIVATE KEY" + strings.Repeat("-", 5) + body
	for _, format := range []string{"json", "cbom", "sarif"} {
		t.Run(format+" in state", func(t *testing.T) {
			deps := fakes()
			deps.inspector = fakeInspector(func(context.Context, transport.Host, credentials) ([]inventory.State, error) {
				return []inventory.State{{Service: "sshd", Version: secret}}, nil
			})
			dir := t.TempDir()
			path := filepath.Join(dir, "r")
			if err := os.WriteFile(path, []byte("previous"), 0o600); err != nil {
				t.Fatal(err)
			}
			code, stdout, stderr := scan(deps, "--inspect", "ostoya@b", "--identity", "id", "--known-hosts", "kh", "--format", format, "--out", path)
			b, err := os.ReadFile(path) // #nosec G304 -- test directory
			if err != nil {
				t.Fatal(err)
			}
			if code != 1 || string(b) != "previous" || strings.Contains(stdout+stderr, body) {
				t.Errorf("code = %d, file = %q, output = %q", code, b, stdout+stderr)
			}
			assertOnlyFile(t, dir, "r")
		})
		t.Run(format+" in error", func(t *testing.T) {
			deps := fakes()
			deps.prober = fakeProber(func(context.Context, target) (inventory.State, error) {
				return inventory.State{}, errors.New("remote output: " + secret)
			})
			code, stdout, stderr := scan(deps, "--target", "ssh=a", "--format", format)
			if code != 1 || stdout == "" || strings.Contains(stdout+stderr, body) {
				t.Errorf("code = %d, output = %q", code, stdout+stderr)
			}
		})
	}
}

func assertOnlyFile(t *testing.T, dir, name string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != name {
		t.Errorf("directory holds %v", entries)
	}
}
