package main

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/nginx"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/sshd"
)

// labProfileFile signs one of the unsigned test profiles in testdata with the
// maintainer key of the fixture.
func (f *planFixture) labProfileFile(name string) string {
	f.t.Helper()
	root, err := os.OpenRoot("testdata")
	if err != nil {
		f.t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	doc, err := root.ReadFile(name + ".json")
	if err != nil {
		f.t.Fatal(err)
	}
	envelope, err := policy.NewEnvelope(doc, f.maintainer)
	if err != nil {
		f.t.Fatal(err)
	}
	return f.file(name+".signed.json", envelope)
}

func sshState(host string) inventory.State {
	kex := []string{"ssh-kex:mlkem768x25519-sha256", "ssh-kex:curve25519-sha256", "ssh-kex:ecdh-sha2-nistp256"}
	return inventory.State{
		HostID: host, Service: sshd.Name, Version: "OpenSSH_10.0p2; OpenSSL 3.5.1",
		Algorithms: append([]string{"ssh-hostkey:ssh-ed25519:256"}, kex...),
		SupportedAlgorithms: []string{"ssh-kex:mlkem768x25519-sha256",
			"ssh-kex:sntrup761x25519-sha512@openssh.com", "ssh-kex:curve25519-sha256"},
		ManagedFile: inventory.ManagedFile{Path: sshd.ManagedPath, Status: inventory.ManagedAbsent},
	}
}

func oldNginxState(host string) inventory.State {
	return inventory.State{
		HostID: host, Service: nginx.Name, Version: "nginx/1.22.1; OpenSSL 3.0.17",
		Algorithms:  []string{"tls-proto:TLSv1.2", "tls-proto:TLSv1.3"},
		ManagedFile: inventory.ManagedFile{Path: nginx.ManagedPath, Status: inventory.ManagedAbsent},
	}
}

// planStates runs the real planner on invented inspection results.
func planStates(t *testing.T, profile string, states ...inventory.State) (int, string, string) {
	t.Helper()
	f := newPlanFixture(t)
	f.deps.planner = defaultPlanDeps().planner
	f.deps.inspector = fakeInspector(func(context.Context, transport.Host, credentials) ([]inventory.State, error) {
		return states, nil
	})
	return f.run(f.args(f.labProfileFile(profile))...)
}

func TestPlannerPrintsDiffsAndPendingActions(t *testing.T) {
	state := sshState("host-a:22")
	state.Algorithms = append(state.Algorithms, "ssh-hostkey:ecdsa-sha2-nistp256:256")
	code, stdout, stderr := planStates(t, "baseline", state)
	want := "--- /dev/null\n+++ b/host-a:22" + sshd.ManagedPath + "\n@@ -0,0 +1,2 @@\n"
	if code != 0 || !strings.HasPrefix(stdout, want) ||
		!strings.Contains(stdout, "+KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n") {
		t.Errorf("exit %d, stdout:\n%s", code, stdout)
	}
	if !strings.Contains(stderr, "host-a:22 sshd: pending ssh-host-key: ") || strings.Contains(stdout, "pending") {
		t.Errorf("stderr:\n%s", stderr)
	}
}

func TestPlannerShowsOtherServicesWhenOneCannotReachTheLevel(t *testing.T) {
	code, stdout, stderr := planStates(t, "baseline", oldNginxState("host-a:22"), sshState("host-a:22"))
	if code != 4 || !strings.Contains(stdout, sshd.ManagedPath) || strings.Contains(stdout, nginx.ManagedPath) {
		t.Errorf("exit %d, stdout:\n%s", code, stdout)
	}
	if !strings.Contains(stderr, "cannot reach the minimum level: host-a:22 nginx") ||
		!strings.Contains(stderr, "OpenSSL 3.5") {
		t.Errorf("stderr:\n%s", stderr)
	}
}

func TestPlannerFailuresWinOverUnreachableLevels(t *testing.T) {
	foreign := sshState("host-b:22")
	foreign.ManagedFile.Status = inventory.ManagedForeign
	unknown := inventory.State{HostID: "host-c:22", Service: "unknown"}
	for name, state := range map[string]inventory.State{"foreign managed file": foreign, "unknown service": unknown} {
		t.Run(name, func(t *testing.T) {
			code, stdout, stderr := planStates(t, "baseline", oldNginxState("host-a:22"), state, sshState("host-a:22"))
			if code != 1 || !strings.Contains(stdout, "b/host-a:22"+sshd.ManagedPath) || strings.Contains(stdout, state.HostID) {
				t.Errorf("exit %d, stdout:\n%s", code, stdout)
			}
			if !strings.Contains(stderr, state.HostID+" "+state.Service) {
				t.Errorf("stderr:\n%s", stderr)
			}
		})
	}
}

// The command does not trust a plugin that claims to reach the level.
func TestCheckProjectionRejectsBadChanges(t *testing.T) {
	table := levels(t)
	state := sshState("host-a:22")
	change := func(content string) plan.Change {
		return plan.Change{HostID: state.HostID, Service: sshd.Name, Path: sshd.ManagedPath,
			After: []byte("# header\n" + content), ProjectedLevel: 3}
	}
	good := "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"
	if err := checkProjection(table, state, 2, []plan.Change{change(good)}); err != nil {
		t.Fatalf("good change: %v", err)
	}
	otherPath, otherHost, otherAction := change(good), change(good), change(good)
	otherPath.Path = "/etc/ssh/sshd_config"
	otherHost.HostID = "host-b:22"
	otherAction.PendingActions = []plan.PendingAction{{Kind: plan.ActionCertificate}}
	for name, changes := range map[string][]plan.Change{
		"below the minimum":    {change("KexAlgorithms curve25519-sha256\n")},
		"forbidden algorithm":  {change("KexAlgorithms mlkem768x25519-sha256,diffie-hellman-group14-sha256\n")},
		"unknown algorithm":    {change("KexAlgorithms mlkem768x25519-sha256,made-up\n")},
		"other directive":      {change(good + "PermitRootLogin yes\n")},
		"repeated directive":   {change(good + good)},
		"empty file":           {change("")},
		"user file":            {otherPath},
		"other host":           {otherHost},
		"foreign action":       {otherAction},
		"two changes":          {change(good), change(good)},
		"nothing, but too low": nil,
	} {
		t.Run(name, func(t *testing.T) {
			minimum := 2
			if changes == nil {
				minimum = 3
			}
			if err := checkProjection(table, state, minimum, changes); err == nil {
				t.Error("accepted")
			}
		})
	}
	// A weaker fallback than any offered now lowers protection.
	strong := state
	strong.Algorithms = []string{"ssh-kex:mlkem768x25519-sha256"}
	if err := checkProjection(table, strong, 2, []plan.Change{change(good)}); err == nil {
		t.Error("accepted a change that adds a weaker key exchange")
	}
}

func TestHostDiffRefusesUnsafeText(t *testing.T) {
	for _, content := range []string{"\x1b[2J\n", "-----BEGIN OPENSSH PRIVATE KEY-----\n"} {
		if diff, err := hostDiff(plan.Change{HostID: "h", Path: "/f", After: []byte(content)}); err == nil {
			t.Errorf("printed %q", diff)
		}
	}
}

func TestLabProfilesAreValid(t *testing.T) {
	f := newPlanFixture(t)
	for _, name := range []string{"baseline", "downgrade", "strict"} {
		f.labProfileFile(name)
	}
}
