package sshd

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	pt "github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/plugintest"
)

const header = "# Managed by Ostoya; do not edit. Key exchange per the signed crypto profile. Sources: https://www.openssh.org/pq.html https://man.openbsd.org/sshd_config#KexAlgorithms\n"

func TestManagedFileDefinition(t *testing.T) {
	if err := managedFile.Check(); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(fileTemplate, "# ") || !strings.Contains(fileTemplate, "https://") {
		t.Error("template must start with a comment naming its source")
	}
}

func inspectLab(t *testing.T, dir string) inventory.State {
	t.Helper()
	f := labFake(t, dir)
	pt.ManagedAbsent(f, ManagedPath)
	st, err := New(f).Inspect(context.Background(), host)
	if err != nil {
		t.Fatal(err)
	}
	if st.ManagedFile.Status != inventory.ManagedAbsent || st.ManagedFile.Path != ManagedPath {
		t.Fatalf("ManagedFile = %+v", st.ManagedFile)
	}
	return st
}

func planOne(t *testing.T, st inventory.State, p policy.Profile) plan.Change {
	t.Helper()
	changes, err := New(nil).Plan(context.Background(), st, p)
	if err != nil || len(changes) != 1 {
		t.Fatalf("Plan = %+v, %v", changes, err)
	}
	return changes[0]
}

func wantUnreachable(t *testing.T, st inventory.State, p policy.Profile, reason string) {
	t.Helper()
	changes, err := New(nil).Plan(context.Background(), st, p)
	var le *plugins.LevelError
	if !errors.Is(err, plugins.ErrCannotReachLevel) || !errors.As(err, &le) || le.Service != Name || changes != nil {
		t.Fatalf("Plan = %+v, %v; want LevelError", changes, err)
	}
	if !strings.Contains(le.Reason, reason) {
		t.Errorf("reason %q does not mention %q", le.Reason, reason)
	}
}

func TestPlanSSHNew(t *testing.T) {
	c := planOne(t, inspectLab(t, "ssh-new"), pt.Profile())
	wantAfter := header + "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"
	if c.Path != ManagedPath || c.Exists || c.Before != nil || string(c.After) != wantAfter {
		t.Fatalf("change = %q exists=%v before=%q after=%q", c.Path, c.Exists, c.Before, c.After)
	}
	if c.ID != "lab/sshd" || c.HostID != "lab" || c.Service != Name || c.ProjectedLevel != 2 || c.Desired.MinimumLevel != 2 {
		t.Errorf("identity %q %q %q level %d", c.ID, c.HostID, c.Service, c.ProjectedLevel)
	}
	wantDiff := "--- /dev/null\n+++ " + ManagedPath + "\n@@ -0,0 +1,2 @@\n+" + strings.TrimSuffix(header, "\n") + "\n+KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"
	if got := c.UnifiedDiff(); got != wantDiff {
		t.Errorf("diff:\n%s\nwant:\n%s", got, wantDiff)
	}
	if len(c.PendingActions) != 1 || c.PendingActions[0].Kind != plan.ActionSSHHostKey ||
		!strings.Contains(c.PendingActions[0].Detail, "also offers ecdsa-sha2-nistp256, rsa-sha2-512, rsa-sha2-256") ||
		!strings.Contains(c.PendingActions[0].Detail, "requires ssh-ed25519") {
		t.Errorf("pending = %+v", c.PendingActions)
	}
}

func TestPlanSSHOldDropsMLKEMAndDH(t *testing.T) {
	st := inspectLab(t, "ssh-old")
	c := planOne(t, st, pt.Profile())
	if want := header + "KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"; string(c.After) != want {
		t.Fatalf("After = %q", c.After)
	}
	if strings.Contains(string(c.After), "mlkem") || strings.Contains(string(c.After), "diffie-hellman") {
		t.Fatal("unsupported or forbidden key exchange written")
	}
	if c.ProjectedLevel != 2 {
		t.Errorf("ProjectedLevel = %d", c.ProjectedLevel)
	}
}

func TestPlanHostKeyNamesFromLevelTable(t *testing.T) {
	st := inspectLab(t, "ssh-new")
	p := pt.Profile()
	p.Spec.SSH.HostKeys = []string{"ssh-ed25519"}
	a := planOne(t, st, pt.Profile())
	b := planOne(t, st, p)
	if !slices.Equal(a.PendingActions, b.PendingActions) || string(a.After) != string(b.After) {
		t.Errorf("ed25519 and ssh-ed25519 differ: %+v vs %+v", a.PendingActions, b.PendingActions)
	}
	p.Spec.SSH.HostKeys = []string{"ssh-dss"}
	wantUnreachable(t, st, p, "ssh-dss")
}

func TestPlanIsIdempotent(t *testing.T) {
	st := inspectLab(t, "ssh-new")
	p := pt.Profile()
	p.Spec.SSH.HostKeys = []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-512", "rsa-sha2-256"}
	c := planOne(t, st, p)
	if len(c.PendingActions) != 0 {
		t.Fatalf("pending = %+v", c.PendingActions)
	}
	st.ManagedFile = inventory.ManagedFile{Path: ManagedPath, Status: inventory.ManagedPresent, Content: c.After}
	changes, err := New(nil).Plan(context.Background(), st, p)
	if err != nil || changes != nil {
		t.Fatalf("second plan = %+v, %v", changes, err)
	}

	// With a pending action the change stays, but the file diff is empty.
	c = planOne(t, st, pt.Profile())
	if !c.Exists || string(c.Before) != string(c.After) || c.UnifiedDiff() != "" || len(c.PendingActions) != 1 {
		t.Fatalf("change = %+v", c)
	}
}

func TestPlanReplacesOwnOlderFile(t *testing.T) {
	st := inspectLab(t, "ssh-new")
	old := header + "KexAlgorithms curve25519-sha256\n"
	st.ManagedFile = inventory.ManagedFile{Path: ManagedPath, Status: inventory.ManagedPresent, Content: []byte(old)}
	c := planOne(t, st, pt.Profile())
	want := "--- " + ManagedPath + "\n+++ " + ManagedPath + "\n@@ -1,2 +1,2 @@\n " + strings.TrimSuffix(header, "\n") + "\n-KexAlgorithms curve25519-sha256\n+KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256\n"
	if got := c.UnifiedDiff(); got != want {
		t.Errorf("diff:\n%s\nwant:\n%s", got, want)
	}
}

func TestPlanNeverAddsWeakerFallback(t *testing.T) {
	st := inspectLab(t, "ssh-new")
	// The server offers only hybrids now, so curve25519 must not be added.
	st.Algorithms = slices.DeleteFunc(slices.Clone(st.Algorithms), func(a string) bool { return strings.HasPrefix(a, "ssh-kex:") })
	st.Algorithms = append(st.Algorithms, "ssh-kex:mlkem768x25519-sha256", "ssh-kex:sntrup761x25519-sha512")
	c := planOne(t, st, pt.Profile())
	if want := header + "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n"; string(c.After) != want {
		t.Fatalf("After = %q", c.After)
	}
}

func TestPlanNeverLowersLevel(t *testing.T) {
	st := inspectLab(t, "ssh-new")
	st.Algorithms = append(slices.Clone(st.Algorithms), "ssh-kex:mlkem1024nistp384-sha384")
	st.SupportedAlgorithms = append(slices.Clone(st.SupportedAlgorithms), "ssh-kex:mlkem1024nistp384-sha384")
	// Level 3 now; the profile only reaches 2.
	wantUnreachable(t, st, pt.Profile(), "")
}

func TestPlanRejectsForbiddenProfileEntry(t *testing.T) {
	p := pt.Profile()
	p.Spec.SSH.Kex = append(p.Spec.SSH.Kex, "diffie-hellman-group14-sha256")
	wantUnreachable(t, inspectLab(t, "ssh-old"), p, "diffie-hellman-group14-sha256")
}

func TestPlanUnreachableMinimum(t *testing.T) {
	p := pt.Profile()
	p.Spec.MinimumLevel = 3
	wantUnreachable(t, inspectLab(t, "ssh-new"), p, "best supported key exchange is level 2")

	p = pt.Profile()
	p.Spec.SSH.Kex = []string{"mlkem768x25519-sha256", "curve25519-sha256"}
	wantUnreachable(t, inspectLab(t, "ssh-old"), p, "mlkem768x25519-sha256 is not listed by ssh -Q kex")

	p.Spec.MinimumLevel = 0
	wantUnreachable(t, inspectLab(t, "ssh-new"), p, "minimumLevel")
}

func TestPlanVersionConstraint(t *testing.T) {
	st := inspectLab(t, "ssh-new")
	st.Version = "OpenSSH_9.8p1; OpenSSL 3.5.9"
	c := planOne(t, st, pt.Profile())
	if strings.Contains(string(c.After), "mlkem") {
		t.Fatalf("mlkem written for OpenSSH 9.8: %q", c.After)
	}
	st.Version = "unknown"
	wantUnreachable(t, st, pt.Profile(), "version is unknown")
	st = inspectLab(t, "ssh-new")
	st.SupportedAlgorithms = nil // ssh -Q unavailable
	wantUnreachable(t, st, pt.Profile(), "not listed by ssh -Q kex")
}

func TestPlanRefusesUnsafeManagedFile(t *testing.T) {
	for _, status := range []inventory.ManagedStatus{inventory.ManagedForeign, inventory.ManagedUnsafe, inventory.ManagedUnavailable, inventory.ManagedNotInspected} {
		st := inspectLab(t, "ssh-new")
		st.ManagedFile = inventory.ManagedFile{Path: ManagedPath, Status: status}
		changes, err := New(nil).Plan(context.Background(), st, pt.Profile())
		if !errors.Is(err, plugins.ErrManagedFile) || changes != nil {
			t.Errorf("%q: Plan = %+v, %v", status, changes, err)
		}
	}
}

func TestPlanChecksInputs(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New(nil).Plan(ctx, inspectLab(t, "ssh-new"), pt.Profile()); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
	if _, err := New(nil).Plan(context.Background(), inventory.State{Service: "nginx"}, pt.Profile()); err == nil {
		t.Error("state of another service accepted")
	}
}
