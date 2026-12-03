//go:build integration

package main

import (
	"encoding/json"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/caddy"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/nginx"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/sshd"
)

// labPlanner is the real command with one difference: it trusts the key that
// the fixture generated for this run.
func labPlanner(t *testing.T) *planFixture {
	t.Helper()
	identity := os.Getenv(transporttest.EnvLabClientKey)
	if identity == "" {
		t.Skipf("%s not set: run through make itest", transporttest.EnvLabClientKey)
	}
	f := newPlanFixture(t)
	verifier, refuse := f.deps.verifier, f.deps.confirm
	f.deps = defaultPlanDeps()
	f.deps.verifier, f.deps.confirm = verifier, refuse
	return f
}

func labArgs(t *testing.T, f *planFixture, profile string, hosts []string, extra ...string) []string {
	t.Helper()
	args := []string{"--profile", profile, "--timeout", "1m",
		"--identity", os.Getenv(transporttest.EnvLabClientKey), "--known-hosts", transporttest.LabKnownHosts(t),
		"--audit-log", f.path("audit.jsonl"), "--audit-key", f.path("audit.key")}
	for _, h := range hosts {
		args = append(args, "--inspect", transporttest.LabUser+"@"+h)
	}
	return append(args, extra...)
}

// plannedFiles maps each file of the diff to its added directives. Every file
// is new, and starts with the comment of its template.
func plannedFiles(t *testing.T, stdout string) map[string]string {
	t.Helper()
	files := map[string]string{}
	var file string
	lines := strings.Split(strings.TrimSuffix(stdout, "\n"), "\n")
	if stdout == "" {
		lines = nil
	}
	for i := 0; i < len(lines); i++ {
		switch line := lines[i]; {
		case line == "--- /dev/null" && i+1 < len(lines):
			i++
			file = strings.TrimPrefix(lines[i], "+++ b/")
			files[file] = ""
		case strings.HasPrefix(line, "@@ -0,0 +1,"), strings.HasPrefix(line, "+# Managed by Ostoya"):
		case strings.HasPrefix(line, "+") && file != "":
			files[file] += line[1:] + "\n"
		default:
			t.Errorf("standard output holds something that is not part of a diff: %q", line)
		}
	}
	return files
}

const (
	oldSSHD  = "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"
	newSSHD  = "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"
	newNginx = "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n"
	newCaddy = "protocols tls1.3\ncurves x25519mlkem768 x25519\n"
)

type labPlanCase struct {
	code  int
	files map[string]string
	// stderr lists texts that must be reported.
	stderr []string
}

func checkLabPlans(t *testing.T, profile string, cases map[string]labPlanCase) {
	t.Helper()
	for _, host := range slices.Sorted(maps.Keys(cases)) {
		want := cases[host]
		t.Run(host, func(t *testing.T) {
			f := labPlanner(t)
			code, stdout, stderr := f.run(labArgs(t, f, f.labProfileFile(profile), []string{host})...)
			t.Logf("exit %d\nstdout:\n%sstderr:\n%s", code, stdout, stderr)
			if code != want.code {
				t.Errorf("exit status %d, want %d", code, want.code)
			}
			if got := plannedFiles(t, stdout); !maps.Equal(got, want.files) {
				t.Errorf("planned files %q, want %q", got, want.files)
			}
			for _, s := range want.stderr {
				if !strings.Contains(stderr, s) {
					t.Errorf("standard error lacks %q", s)
				}
			}
			if strings.Contains(stdout+stderr, "PRIVATE KEY") || strings.Contains(stderr, "withheld") {
				t.Error("output mentions a private key or withholds a message")
			}
		})
	}
}

func at(host, path string) string { return host + ":22" + path }

// Acceptance criterion of stage K2: a correct plan for every crypto container.
// The expected plans are explained in
// docs/adr/0008-crypto-plan-and-version-constraints.md. Every container also
// runs sshd; the Caddy container has no sudo, so that one cannot be inspected.
func TestLabPlanBaseline(t *testing.T) {
	hostKey := "pending ssh-host-key"
	checkLabPlans(t, "baseline", map[string]labPlanCase{
		"ssh-old": {0, map[string]string{at("ssh-old", sshd.ManagedPath): oldSSHD}, []string{hostKey}},
		"ssh-new": {0, map[string]string{at("ssh-new", sshd.ManagedPath): newSSHD}, []string{hostKey}},
		"nginx-old": {4, map[string]string{at("nginx-old", sshd.ManagedPath): oldSSHD},
			[]string{"cannot reach the minimum level: nginx-old:22 nginx", "X25519MLKEM768 needs OpenSSL 3.5 or later"}},
		"nginx-new": {0, map[string]string{
			at("nginx-new", sshd.ManagedPath):  newSSHD,
			at("nginx-new", nginx.ManagedPath): newNginx,
		}, []string{"nginx-new:22 nginx: pending certificate"}},
		"caddy": {1, map[string]string{at("caddy", caddy.ManagedPath): newCaddy},
			[]string{"caddy:22 caddy: pending certificate", "sshd"}},
		"wg-a": {0, map[string]string{at("wg-a", sshd.ManagedPath): newSSHD}, []string{"wg-a:22 wireguard: pending wireguard-psk"}},
		"wg-b": {0, map[string]string{at("wg-b", sshd.ManagedPath): newSSHD}, []string{"wg-b:22 wireguard: pending wireguard-psk"}},
	})
}

// Level 3 is reachable only for TLS with OpenSSL 3.5.
func TestLabPlanStrict(t *testing.T) {
	cannot := func(host, service string) string { return "cannot reach the minimum level: " + host + ":22 " + service }
	none := map[string]string{}
	checkLabPlans(t, "strict", map[string]labPlanCase{
		"ssh-old":   {4, none, []string{cannot("ssh-old", "sshd")}},
		"ssh-new":   {4, none, []string{cannot("ssh-new", "sshd")}},
		"nginx-old": {4, none, []string{cannot("nginx-old", "sshd"), cannot("nginx-old", "nginx")}},
		"nginx-new": {4, map[string]string{
			at("nginx-new", nginx.ManagedPath): "ssl_protocols TLSv1.3;\nssl_ecdh_curve SecP384r1MLKEM1024:X25519MLKEM768:X25519;\n",
		}, []string{cannot("nginx-new", "sshd")}},
		"caddy": {1, none, []string{cannot("caddy", "caddy")}},
		"wg-a":  {4, none, []string{cannot("wg-a", "sshd"), cannot("wg-a", "wireguard")}},
		"wg-b":  {4, none, []string{cannot("wg-b", "sshd"), cannot("wg-b", "wireguard")}},
	})
}

var labCrypto = []string{"ssh-old", "ssh-new", "nginx-old", "nginx-new", "caddy", "wg-a", "wg-b"}

// A rejected profile ends with status 3 and prints nothing, even if a host
// could not be reached either.
func TestLabPlanRejections(t *testing.T) {
	f := labPlanner(t)
	hosts := append([]string{"no-such-host"}, labCrypto...)

	other := newPlanFixture(t)
	f.refused(3, "profile rejected", labArgs(t, f, other.labProfileFile("baseline"), hosts)...)

	code, _, stderr := f.run(labArgs(t, f, f.labProfileFile("baseline"), []string{"ssh-new"})...)
	if code != 0 {
		t.Fatalf("accept baseline: exit %d: %s", code, stderr)
	}
	weak := f.labProfileFile("downgrade")
	code, stdout, stderr := f.run(labArgs(t, f, weak, []string{"ssh-new"})...)
	if code != 3 || stdout != "" || !strings.Contains(stderr, "--allow-downgrade") {
		t.Errorf("downgrade: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}

	// Even a confirmed downgrade of the profile does not plan to weaken a
	// host that already does better.
	f.deps.confirm = func(string) (string, error) { return "lab-baseline@2", nil }
	code, stdout, stderr = f.run(labArgs(t, f, weak, []string{"ssh-new"}, "--allow-downgrade")...)
	if code != 4 || stdout != "" || !strings.Contains(stderr, "lower the level") {
		t.Errorf("confirmed downgrade: exit %d, stdout %q, stderr %q", code, stdout, stderr)
	}
}

// Planning is read-only: a scan sees the same targets before and after, and
// planning again gives the same plan, with every managed file still absent.
func TestLabPlanChangesNothing(t *testing.T) {
	f := labPlanner(t)
	type snapshot struct{ Assets, Errors json.RawMessage }
	scanNow := func() (string, string) {
		var s snapshot
		if err := json.Unmarshal(labScan(t, "json"), &s); err != nil {
			t.Fatal(err)
		}
		if len(s.Assets) == 0 {
			t.Fatal("scan reports no assets")
		}
		return string(s.Assets), string(s.Errors)
	}
	assets, errs := scanNow()
	profile := f.labProfileFile("baseline")
	// All containers at once: the failed inspection wins over the level.
	code, first, stderr := f.run(labArgs(t, f, profile, labCrypto)...)
	if code != 1 || len(plannedFiles(t, first)) != 8 {
		t.Fatalf("exit %d, stdout:\n%sstderr:\n%s", code, first, stderr)
	}
	if _, second, _ := f.run(labArgs(t, f, profile, labCrypto)...); second != first {
		t.Errorf("second plan differs:\n%s", second)
	}
	if a, e := scanNow(); a != assets || e != errs {
		t.Errorf("targets changed:\nbefore %s %s\nafter %s %s", assets, errs, a, e)
	}
}
