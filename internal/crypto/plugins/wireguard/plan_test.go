package wireguard

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	pt "github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/plugintest"
)

func inspectLab(t *testing.T, dir string) inventory.State {
	t.Helper()
	st, err := New(labFake(t, dir)).Inspect(context.Background(), host)
	if err != nil {
		t.Fatal(err)
	}
	if st.Peers != 1 {
		t.Fatalf("Peers = %d", st.Peers)
	}
	return st
}

func TestPlanPendingPSKOnBothEnds(t *testing.T) {
	for _, dir := range []string{"wg-a", "wg-b"} {
		st := inspectLab(t, dir)
		changes, err := New(nil).Plan(context.Background(), st, pt.Profile())
		if err != nil || len(changes) != 1 {
			t.Fatalf("%s: Plan = %+v, %v", dir, changes, err)
		}
		c := changes[0]
		if c.Path != "" || c.After != nil || c.UnifiedDiff() != "" || c.ProjectedLevel != 2 || c.Service != Name {
			t.Errorf("%s: change = %+v", dir, c)
		}
		if len(c.PendingActions) != 1 || c.PendingActions[0].Kind != plan.ActionWireGuardPSK ||
			!strings.Contains(c.PendingActions[0].Detail, "both endpoints") || !strings.Contains(c.PendingActions[0].Detail, "every 30 days") {
			t.Errorf("%s: pending = %+v", dir, c.PendingActions)
		}
		b, _ := json.Marshal(c)
		for _, fp := range st.PublicFingerprints {
			_, key, _ := strings.Cut(fp, ":")
			if strings.Contains(string(b), key) {
				t.Errorf("%s: change contains key bytes", dir)
			}
		}
	}
}

func TestPlanPSKAlreadyPresent(t *testing.T) {
	st := inspectLab(t, "wg-a")
	st.Algorithms = []string{"wg-psk:present"}
	if changes, err := New(nil).Plan(context.Background(), st, pt.Profile()); err != nil || changes != nil {
		t.Fatalf("Plan = %+v, %v", changes, err)
	}
}

func TestPlanUnreachable(t *testing.T) {
	st := inspectLab(t, "wg-a")
	p := pt.Profile()
	p.Spec.WireGuard.RequirePSK = false
	cases := map[string]func(){
		"does not require": func() {},
		"level is 2":       func() { p.Spec.WireGuard.RequirePSK = true; p.Spec.MinimumLevel = 3 },
		"no peers":         func() { p.Spec.MinimumLevel = 2; st.Peers = 0 },
	}
	for _, reason := range []string{"does not require", "level is 2", "no peers"} {
		cases[reason]()
		changes, err := New(nil).Plan(context.Background(), st, p)
		var le *plugins.LevelError
		if !errors.Is(err, plugins.ErrCannotReachLevel) || !errors.As(err, &le) || changes != nil || !strings.Contains(le.Reason, reason) {
			t.Errorf("%s: Plan = %+v, %v", reason, changes, err)
		}
	}
}
