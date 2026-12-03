package nginx

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	pt "github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/plugintest"
)

const header = "# Managed by Ostoya; do not edit. TLS per the signed crypto profile. Sources: https://nginx.org/en/docs/http/ngx_http_ssl_module.html#ssl_ecdh_curve https://openssl-library.org/news/openssl-3.5-notes/\n"

func TestManagedFileDefinition(t *testing.T) {
	if err := managedFile.Check(); err != nil {
		t.Fatal(err)
	}
	for _, tok := range groupTokens {
		if _, err := managedFile.Render([]string{"TLSv1.3"}, []string{tok}); err != nil {
			t.Errorf("group token %q is not in the vocabulary: %v", tok, err)
		}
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
	if st.ManagedFile.Status != inventory.ManagedAbsent {
		t.Fatalf("ManagedFile = %+v", st.ManagedFile)
	}
	return st
}

func planErr(t *testing.T, st inventory.State, p policy.Profile, reason string) {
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

func TestPlanNginxNew(t *testing.T) {
	changes, err := New(nil).Plan(context.Background(), inspectLab(t, "nginx-new"), pt.Profile())
	if err != nil || len(changes) != 1 {
		t.Fatalf("Plan = %+v, %v", changes, err)
	}
	c := changes[0]
	want := header + "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n"
	if c.Path != ManagedPath || c.Exists || string(c.After) != want || c.ProjectedLevel != 2 {
		t.Fatalf("change = %q %v %q level %d", c.Path, c.Exists, c.After, c.ProjectedLevel)
	}
	if !strings.HasPrefix(c.UnifiedDiff(), "--- /dev/null\n+++ "+ManagedPath+"\n@@ -0,0 +1,3 @@\n") {
		t.Errorf("diff = %q", c.UnifiedDiff())
	}
	if len(c.PendingActions) != 1 || c.PendingActions[0].Kind != plan.ActionCertificate {
		t.Fatalf("pending = %+v", c.PendingActions)
	}
	d := c.PendingActions[0].Detail
	for _, s := range []string{"key type ecdsa-p384", "at most 90 days", "K4", "current certificate keys: ecdsa:256"} {
		if !strings.Contains(d, s) {
			t.Errorf("certificate action %q lacks %q", d, s)
		}
	}
}

func TestPlanNginxOldCannotReachHybrid(t *testing.T) {
	planErr(t, inspectLab(t, "nginx-old"), pt.Profile(), "X25519MLKEM768 needs OpenSSL 3.5 or later")
}

func TestPlanNginxOldAtLevelOne(t *testing.T) {
	p := pt.Profile()
	p.Spec.MinimumLevel = 1
	changes, err := New(nil).Plan(context.Background(), inspectLab(t, "nginx-old"), p)
	if err != nil || len(changes) != 1 {
		t.Fatalf("Plan = %+v, %v", changes, err)
	}
	if want := header + "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519;\n"; string(changes[0].After) != want || changes[0].ProjectedLevel != 1 {
		t.Errorf("After = %q level %d", changes[0].After, changes[0].ProjectedLevel)
	}
}

func TestPlanHybridNeedsTLS13(t *testing.T) {
	p := pt.Profile()
	p.Spec.TLS.Protocols = []string{"TLSv1.2"}
	planErr(t, inspectLab(t, "nginx-new"), p, "X25519MLKEM768 needs TLSv1.3")
}

func TestPlanRejectsForbiddenProtocol(t *testing.T) {
	p := pt.Profile()
	p.Spec.TLS.Protocols = []string{"TLSv1.1", "TLSv1.3"}
	planErr(t, inspectLab(t, "nginx-new"), p, "TLSv1.1")
}

func TestPlanUnknownLibrary(t *testing.T) {
	st := inspectLab(t, "nginx-new")
	st.Version = "nginx/1.26.3; BoringSSL"
	planErr(t, st, pt.Profile(), "OpenSSL")
}

func TestPlanNeverDropsExistingHybridForClassical(t *testing.T) {
	st := inspectLab(t, "nginx-new")
	st.Algorithms = append(st.Algorithms, "tls-group:X25519MLKEM768")
	c, err := New(nil).Plan(context.Background(), st, pt.Profile())
	if err != nil || len(c) != 1 {
		t.Fatalf("Plan = %+v, %v", c, err)
	}
	// X25519 is weaker than every group offered now, so it is not added.
	if want := header + "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768;\n"; string(c[0].After) != want {
		t.Errorf("After = %q", c[0].After)
	}
}

func TestPlanWithoutCertificateRequirements(t *testing.T) {
	p := pt.Profile()
	p.Spec.Certificates = policy.Certificates{}
	c, err := New(nil).Plan(context.Background(), inspectLab(t, "nginx-new"), p)
	if err != nil || len(c) != 1 || len(c[0].PendingActions) != 0 {
		t.Fatalf("Plan = %+v, %v", c, err)
	}
	// The retained certificate key is judged by the level table instead.
	st := inspectLab(t, "nginx-new")
	st.Algorithms = append(st.Algorithms, "cert-key:rsa:1024")
	planErr(t, st, p, "cert-key:rsa:1024")
}
