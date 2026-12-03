//go:build integration

package plugins_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/caddy"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/managed"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/nginx"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/sshd"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/wireguard"
)

type labCase struct {
	service       string
	plugin        plugins.Plugin
	versionPrefix string
	want, absent  []string // absent: not enabled
	unsupported   []string // neither enabled nor supported
	// fingerprints: Caddy manages its certificates itself, so they are
	// fingerprinted by the TLS probe instead.
	noFingerprints bool
	// plan is the expected plan for labProfile (docs/adr/0008).
	plan labPlan
}

type labPlan struct {
	path        string // managed file; empty for WireGuard
	lines       []string
	actions     []plan.ActionKind
	unreachable string // reason of the expected LevelError
}

// labProfile is the baseline profile of SPEC section 7, built here so the
// test does not depend on signed profile files.
func labProfile() policy.Profile {
	return policy.Profile{
		APIVersion: "ostoya.dev/v1",
		Kind:       "CryptoProfile",
		Metadata:   policy.Metadata{Name: "lab-baseline", Version: 1, Issued: "2026-12-03", Sources: []string{"https://www.openssh.org/pq.html"}},
		Spec: policy.Settings{
			MinimumLevel: 2,
			TLS:          policy.TLS{Protocols: []string{"TLSv1.3"}, Groups: []string{"X25519MLKEM768", "X25519"}},
			SSH: policy.SSH{
				Kex:      []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"},
				HostKeys: []string{"ssh-ed25519"},
			},
			WireGuard:    policy.WireGuard{RequirePSK: true, PSKRotationDays: 30},
			Certificates: policy.Certificates{KeyType: "ecdsa", MaxLifetimeDays: 90},
		},
	}
}

func checkPlan(t *testing.T, c labCase, st inventory.State) {
	t.Helper()
	want := c.plan
	if want.path != "" && (st.ManagedFile.Path != want.path || st.ManagedFile.Status != inventory.ManagedAbsent) {
		t.Fatalf("%s: managed file = %q %q, want absent %q", c.service, st.ManagedFile.Path, st.ManagedFile.Status, want.path)
	}
	changes, err := c.plugin.Plan(context.Background(), st, labProfile())
	if want.unreachable != "" {
		var le *plugins.LevelError
		if !errors.Is(err, plugins.ErrCannotReachLevel) || !errors.As(err, &le) || changes != nil || !strings.Contains(le.Reason, want.unreachable) {
			t.Fatalf("%s: Plan = %+v, %v; want LevelError %q", c.service, changes, err, want.unreachable)
		}
		return
	}
	if err != nil || len(changes) != 1 {
		t.Fatalf("%s: Plan = %+v, %v", c.service, changes, err)
	}
	ch := changes[0]
	if ch.HostID != c.service || ch.Service != c.plugin.Name() || ch.ProjectedLevel != 2 || ch.Path != want.path || ch.Exists {
		t.Errorf("%s: change %q %q level %d path %q exists %v", c.service, ch.HostID, ch.Service, ch.ProjectedLevel, ch.Path, ch.Exists)
	}
	var kinds []plan.ActionKind
	for _, a := range ch.PendingActions {
		kinds = append(kinds, a.Kind)
	}
	if !slices.Equal(kinds, want.actions) {
		t.Errorf("%s: pending actions %q, want %q", c.service, kinds, want.actions)
	}
	diff := ch.UnifiedDiff()
	if want.path == "" {
		if diff != "" || ch.After != nil {
			t.Errorf("%s: unexpected file change %q", c.service, diff)
		}
		return
	}
	got := strings.Split(strings.TrimSuffix(string(ch.After), "\n"), "\n")
	if !strings.HasPrefix(got[0], "# Managed by Ostoya") || !slices.Equal(got[1:], want.lines) {
		t.Errorf("%s: After = %q, want lines %q", c.service, ch.After, want.lines)
	}
	if !strings.HasPrefix(diff, "--- /dev/null\n+++ "+want.path+"\n@@ -0,0 +1,") {
		t.Errorf("%s: diff = %q", c.service, diff)
	}
	t.Logf("%s plan:\n%s", c.service, diff)
}

func inspect(t *testing.T, c labCase) inventory.State {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	h := transporttest.LabHost(c.service)
	ok, err := c.plugin.Detect(ctx, h)
	if err != nil || !ok {
		t.Fatalf("%s: Detect = %v, %v", c.service, ok, err)
	}
	st, err := c.plugin.Inspect(ctx, h)
	if err != nil {
		t.Fatalf("%s: %v", c.service, err)
	}
	b, _ := json.Marshal(st)
	if strings.Contains(string(b), "PRIVATE") || strings.Contains(string(b), "(hidden)") {
		t.Fatalf("%s: state contains key material: %s", c.service, b)
	}
	if st.HostID != c.service || st.Service != c.plugin.Name() || st.Level != 0 {
		t.Errorf("%s: identity %q %q level %d", c.service, st.HostID, st.Service, st.Level)
	}
	if !strings.HasPrefix(st.Version, c.versionPrefix) {
		t.Errorf("%s: Version = %q, want prefix %q", c.service, st.Version, c.versionPrefix)
	}
	for _, w := range c.want {
		if !slices.Contains(st.Algorithms, w) {
			t.Errorf("%s: Algorithms lacks %s: %q", c.service, w, st.Algorithms)
		}
	}
	for _, a := range c.absent {
		for _, alg := range st.Algorithms {
			if strings.HasPrefix(alg, a) {
				t.Errorf("%s: unexpected enabled %s", c.service, alg)
			}
		}
	}
	for _, a := range c.unsupported {
		for _, alg := range append(slices.Clone(st.Algorithms), st.SupportedAlgorithms...) {
			if strings.HasPrefix(alg, a) {
				t.Errorf("%s: unexpected %s", c.service, alg)
			}
		}
	}
	return st
}

func TestLabInspection(t *testing.T) {
	conn := transporttest.LabConnector(t)
	cases := []labCase{
		{
			service: "ssh-old", plugin: sshd.New(conn), versionPrefix: "OpenSSH_9.2; OpenSSL 3.0.",
			want:        []string{"ssh-kex:sntrup761x25519-sha512@openssh.com", "ssh-kex:curve25519-sha256", "ssh-kex:diffie-hellman-group14-sha256", "ssh-hostkey:ssh-ed25519:256"},
			unsupported: []string{"ssh-kex:mlkem"},
			plan: labPlan{
				path:    sshd.ManagedPath,
				lines:   []string{"KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256"},
				actions: []plan.ActionKind{plan.ActionSSHHostKey},
			},
		},
		{
			service: "ssh-new", plugin: sshd.New(conn), versionPrefix: "OpenSSH_10.",
			want:   []string{"ssh-kex:mlkem768x25519-sha256", "ssh-kex:curve25519-sha256", "ssh-hostkey:ssh-ed25519:256", "ssh-mac:hmac-sha1"},
			absent: []string{"ssh-kex:diffie-hellman-group14-sha256"},
			plan: labPlan{
				path:    sshd.ManagedPath,
				lines:   []string{"KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256"},
				actions: []plan.ActionKind{plan.ActionSSHHostKey},
			},
		},
		{
			service: "nginx-old", plugin: nginx.New(conn), versionPrefix: "nginx/1.22.1; OpenSSL 3.0.",
			want: []string{"tls-proto:TLSv1.2", "tls-proto:TLSv1.3", "cert-key:ecdsa:256"},
			plan: labPlan{path: nginx.ManagedPath, unreachable: "X25519MLKEM768 needs OpenSSL 3.5 or later"},
		},
		{
			service: "nginx-new", plugin: nginx.New(conn), versionPrefix: "nginx/1.26.3; OpenSSL 3.5.",
			want: []string{"tls-proto:TLSv1.2", "tls-proto:TLSv1.3", "cert-key:ecdsa:256"},
			plan: labPlan{
				path:    nginx.ManagedPath,
				lines:   []string{"ssl_protocols TLSv1.3;", "ssl_ecdh_curve X25519MLKEM768:X25519;"},
				actions: []plan.ActionKind{plan.ActionCertificate},
			},
		},
		{
			service: "caddy", plugin: caddy.New(conn), versionPrefix: "Caddy v2.10.",
			want: []string{"tls-proto:TLSv1.2", "tls-proto:TLSv1.3"}, noFingerprints: true,
			plan: labPlan{
				path:    caddy.ManagedPath,
				lines:   []string{"protocols tls1.3", "curves x25519mlkem768 x25519"},
				actions: []plan.ActionKind{plan.ActionCertificate},
			},
		},
		{
			service: "wg-a", plugin: wireguard.New(conn), versionPrefix: "wireguard-tools v",
			want: []string{"wg-psk:absent"},
			plan: labPlan{actions: []plan.ActionKind{plan.ActionWireGuardPSK}},
		},
		{
			service: "wg-b", plugin: wireguard.New(conn), versionPrefix: "wireguard-tools v",
			want: []string{"wg-psk:absent"},
			plan: labPlan{actions: []plan.ActionKind{plan.ActionWireGuardPSK}},
		},
	}
	for _, c := range cases {
		t.Run(c.service, func(t *testing.T) {
			st := inspect(t, c)
			checkPlan(t, c, st)
			if !c.noFingerprints && len(st.PublicFingerprints) == 0 {
				t.Errorf("no public fingerprints: %+v", st)
			}
		})
	}
}

func TestLabDetectNegative(t *testing.T) {
	conn := transporttest.LabConnector(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	for _, c := range []struct {
		service string
		plugin  plugins.Plugin
	}{
		{"ssh-new", nginx.New(conn)},
		{"ssh-new", wireguard.New(conn)},
		{"ssh-new", caddy.New(conn)},
		{"nginx-new", wireguard.New(conn)},
	} {
		ok, err := c.plugin.Detect(ctx, transporttest.LabHost(c.service))
		if err != nil || ok {
			t.Errorf("%s on %s: Detect = %v, %v; want false", c.plugin.Name(), c.service, ok, err)
		}
	}
}

// TestLabManagedFileChecks runs the managed file checks with the real stat
// and grep of Debian (coreutils) and Alpine (busybox).
func TestLabManagedFileChecks(t *testing.T) {
	conn := transporttest.LabConnector(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	lists := []managed.List{{Separator: ",", Vocabulary: []string{"a"}}}
	for _, service := range []string{"ssh-new", "caddy"} {
		e, err := conn.Open(ctx, transporttest.LabHost(service))
		if err != nil {
			t.Fatal(err)
		}
		for path, want := range map[string]inventory.ManagedStatus{
			"/etc/ostoya-absent/50-ostoya.conf": inventory.ManagedAbsent,
			"/tmp/50-ostoya.conf":               inventory.ManagedUnsafe, // /tmp is world-writable
			"/etc/passwd":                       inventory.ManagedForeign,
		} {
			f := managed.File{Path: path, Template: "# Managed by Ostoya\nA %s\n", Lists: lists}
			mf, err := f.Inspect(ctx, e)
			if err != nil || mf.Status != want || mf.Content != nil {
				t.Errorf("%s %s: %q %q, %v; want %q", service, path, mf.Status, mf.Content, err, want)
			}
		}
		_ = e.Close()
	}
}
