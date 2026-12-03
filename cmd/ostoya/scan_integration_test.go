//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	js "github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
)

// labScan scans every crypto container of the lab with the real command and
// returns the report in the given format. The TLS probe uses the system roots,
// so the runner must trust the lab certificates (SSL_CERT_FILE).
func labScan(t *testing.T, format string) []byte {
	t.Helper()
	identity := os.Getenv(transporttest.EnvLabClientKey)
	if identity == "" {
		t.Skipf("%s not set: run through make itest", transporttest.EnvLabClientKey)
	}
	args := []string{"crypto", "scan", "--format", format, "--timeout", "1m",
		"--identity", identity, "--known-hosts", transporttest.LabKnownHosts(t),
		"--target", "ssh=ssh-old", "--target", "ssh=ssh-new",
		"--target", "tls=nginx-old", "--target", "tls=nginx-new", "--target", "tls=caddy",
	}
	for _, host := range []string{"ssh-old", "ssh-new", "nginx-old", "nginx-new", "caddy", "wg-a", "wg-b"} {
		args = append(args, "--inspect", transporttest.LabUser+"@"+host)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	var stdout, stderr bytes.Buffer
	// Exit status 1: some parts cannot be assessed, see TestLabScanLevels.
	if code := runWith(ctx, defaultDeps(), args, &stdout, &stderr); code != 1 {
		t.Fatalf("exit status %d, stderr:\n%s", code, stderr.String())
	}
	if strings.Contains(stdout.String()+stderr.String(), "PRIVATE KEY") {
		t.Fatal("output mentions a private key")
	}
	return stdout.Bytes()
}

// Acceptance criterion of stage K1: every crypto container is classified
// correctly. The expected levels are explained in
// docs/adr/0006-crypto-levels-and-reports.md.
func TestLabScanLevels(t *testing.T) {
	var doc struct {
		Assets []struct {
			HostID, Service, Source string
			Level, WeakestAccepted  int
			Assessed                bool
		}
		Errors []struct{ Target, Message string }
	}
	if err := json.Unmarshal(labScan(t, "json"), &doc); err != nil {
		t.Fatal(err)
	}
	type verdict struct{ level, weakest int }
	want := map[string]verdict{
		"ssh-old:22 ssh probe":      {0, 0},
		"ssh-old:22 sshd inspect":   {0, 0},
		"ssh-new:22 ssh probe":      {2, 1},
		"ssh-new:22 sshd inspect":   {2, 1},
		"nginx-old:443 tls probe":   {1, 1},
		"nginx-new:443 tls probe":   {2, 1},
		"caddy:443 tls probe":       {2, 1},
		"wg-a:22 wireguard inspect": {1, 1},
		"wg-b:22 wireguard inspect": {1, 1},
	}
	// Without explicit groups, inspection cannot assess a TLS server; the
	// probe does.
	unassessed := []string{"nginx-old:22 nginx inspect", "nginx-new:22 nginx inspect", "caddy:22 caddy inspect"}
	seen := map[string]bool{}
	for _, a := range doc.Assets {
		key := a.HostID + " " + a.Service + " " + a.Source
		seen[key] = true
		if w, ok := want[key]; ok && (!a.Assessed || (verdict{a.Level, a.WeakestAccepted}) != w) {
			t.Errorf("%s: level %d, weakest %d, assessed %v; want %d, %d", key, a.Level, a.WeakestAccepted, a.Assessed, w.level, w.weakest)
		}
		if slices.Contains(unassessed, key) && a.Assessed {
			t.Errorf("%s: assessed at level %d without any group", key, a.Level)
		}
	}
	for key := range want {
		if !seen[key] {
			t.Errorf("%s is missing from the report", key)
		}
	}
	for _, key := range unassessed {
		if !seen[key] {
			t.Errorf("%s is missing from the report", key)
		}
	}
	// The only other expected failure: the Caddy container has no sudo, so its
	// own SSH server cannot be inspected.
	allowed := []string{"nginx-old:22/nginx", "nginx-new:22/nginx", "caddy:22/caddy", "caddy:22"}
	for _, e := range doc.Errors {
		if !slices.Contains(allowed, e.Target) || (e.Target == "caddy:22" && !strings.Contains(e.Message, "sshd")) {
			t.Errorf("unexpected scan error: %s: %s", e.Target, e.Message)
		}
	}
}

func TestLabScanReportsMatchSchemas(t *testing.T) {
	const cdx = "http://cyclonedx.org/schema/"
	const sarif = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	vendored := os.DirFS("../../internal/core/report/testdata")
	for format, c := range map[string]struct {
		root      string
		resources map[string]string
	}{
		"cbom": {cdx + "bom-1.6.schema.json", map[string]string{
			cdx + "bom-1.6.schema.json":  "bom-1.6.schema.json",
			cdx + "spdx.schema.json":     "spdx.schema.json",
			cdx + "jsf-0.82.schema.json": "jsf-0.82.schema.json",
		}},
		"sarif": {sarif, map[string]string{sarif: "sarif-schema-2.1.0.json"}},
	} {
		t.Run(format, func(t *testing.T) {
			compiler := js.NewCompiler()
			compiler.AssertFormat()
			compiler.UseLoader(js.SchemeURLLoader{})
			for url, file := range c.resources {
				b, err := fs.ReadFile(vendored, file)
				if err != nil {
					t.Fatal(err)
				}
				doc, err := js.UnmarshalJSON(bytes.NewReader(b))
				if err != nil {
					t.Fatal(err)
				}
				if err := compiler.AddResource(url, doc); err != nil {
					t.Fatal(err)
				}
			}
			schema, err := compiler.Compile(c.root)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := js.UnmarshalJSON(bytes.NewReader(labScan(t, format)))
			if err != nil {
				t.Fatal(err)
			}
			if err := schema.Validate(doc); err != nil {
				t.Error(err)
			}
		})
	}
}
