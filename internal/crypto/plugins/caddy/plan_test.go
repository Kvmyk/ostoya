package caddy

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	pt "github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/plugintest"
)

const header = "# Managed by Ostoya; do not edit. TLS per the signed crypto profile. Sources: https://caddyserver.com/docs/caddyfile/directives/tls https://go.dev/doc/go1.24#cryptotlspkgcryptotls\n"

func TestManagedFileDefinition(t *testing.T) {
	if err := managedFile.Check(); err != nil {
		t.Fatal(err)
	}
	for _, tok := range curveTokens {
		if _, err := managedFile.Render([]string{"tls1.3"}, []string{tok}); err != nil {
			t.Errorf("curve %q is not in the vocabulary: %v", tok, err)
		}
	}
}

func inspectLab(t *testing.T) inventory.State {
	t.Helper()
	f := labFake(t)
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

func TestPlanLab(t *testing.T) {
	changes, err := New(nil).Plan(context.Background(), inspectLab(t), pt.Profile())
	if err != nil || len(changes) != 1 {
		t.Fatalf("Plan = %+v, %v", changes, err)
	}
	c := changes[0]
	if want := header + "protocols tls1.3\ncurves x25519mlkem768 x25519\n"; string(c.After) != want || c.Path != ManagedPath || c.ProjectedLevel != 2 {
		t.Fatalf("change %q %q level %d", c.Path, c.After, c.ProjectedLevel)
	}
	if len(c.PendingActions) != 1 || c.PendingActions[0].Kind != plan.ActionCertificate {
		t.Errorf("pending = %+v", c.PendingActions)
	}
}

func TestPlanProtocolRange(t *testing.T) {
	p := pt.Profile()
	p.Spec.TLS.Protocols = []string{"TLSv1.2", "TLSv1.3"}
	changes, err := New(nil).Plan(context.Background(), inspectLab(t), p)
	if err != nil || len(changes) != 1 || !strings.Contains(string(changes[0].After), "\nprotocols tls1.2\n") {
		t.Fatalf("Plan = %+v, %v", changes, err)
	}
	p.Spec.TLS.Protocols = []string{"TLSv1.2"}
	p.Spec.MinimumLevel = 1
	p.Spec.TLS.Groups = []string{"X25519"}
	if _, err := New(nil).Plan(context.Background(), inspectLab(t), p); !errors.Is(err, plugins.ErrCannotReachLevel) {
		t.Errorf("range without TLS 1.3: %v", err)
	}
}

func TestPlanVersionConstraints(t *testing.T) {
	for version, reason := range map[string]string{
		"Caddy v2.10.2":            "Go version of Caddy is unknown",
		"Caddy v2.10.2; Go 1.23.4": "Go 1.24",
		"Caddy v2.9.1; Go 1.25.0":  "Caddy 2.10",
	} {
		st := inspectLab(t)
		st.Version = version
		changes, err := New(nil).Plan(context.Background(), st, pt.Profile())
		var le *plugins.LevelError
		if !errors.As(err, &le) || changes != nil || !strings.Contains(le.Reason, reason) {
			t.Errorf("%s: Plan = %+v, %v; want reason %q", version, changes, err, reason)
		}
	}
}
