package caddy

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
	pt "github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/plugintest"
)

var host = transport.Host{ID: "lab", Address: "caddy", User: "ostoya"}

var adapt = transport.Command{Path: "/usr/bin/caddy", Args: []string{"adapt", "--config", "/etc/caddy/Caddyfile"}}

func labFake(t *testing.T) *transporttest.Fake {
	return pt.Fake(t, "testdata/caddy", []pt.Fixture{
		{Command: transport.Command{Path: "/usr/bin/caddy", Args: []string{"version"}}, File: "caddy-version.stdout"},
		{Command: transport.Command{Path: "/usr/bin/caddy", Args: []string{"build-info"}}, File: "caddy-build-info.stdout"},
		{Command: adapt, File: "caddy-adapt.stdout"},
	})
}

func TestInspectLab(t *testing.T) {
	st, err := New(labFake(t)).Inspect(context.Background(), host)
	if err != nil {
		t.Fatal(err)
	}
	if st.Service != "caddy" || st.Version != "Caddy v2.10.2; Go 1.25.0" || st.Level != 0 {
		t.Fatalf("service %q version %q level %d", st.Service, st.Version, st.Level)
	}
	// The lab Caddyfile sets no curves: groups come from the TLS probe.
	if want := []string{"tls-proto:TLSv1.2", "tls-proto:TLSv1.3"}; !slices.Equal(st.Algorithms, want) {
		t.Fatalf("Algorithms = %q, want %q", st.Algorithms, want)
	}
}

func TestParseExplicitPolicies(t *testing.T) {
	b, err := os.ReadFile("testdata/policies.json")
	if err != nil {
		t.Fatal(err)
	}
	f := labFake(t)
	f.Responses[adapt.String()] = transport.Result{Stdout: b}
	st, err := New(f).Inspect(context.Background(), host)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"tls-proto:TLSv1.3", "tls-proto:TLSv1.2",
		"tls-group:X25519MLKEM768", "tls-group:X25519", "tls-group:CurveP256",
		"tls-cipher:TLS_AES_256_GCM_SHA384",
		"cert-key:ecdsa:384", "cert-key:rsa:2048",
	}
	if !slices.Equal(st.Algorithms, want) {
		t.Fatalf("Algorithms = %q, want %q", st.Algorithms, want)
	}
}

func TestInvalidJSONErrorOmitsOutput(t *testing.T) {
	f := labFake(t)
	f.Responses[adapt.String()] = transport.Result{Stdout: []byte(`{"apps": "token=hunter2"`)}
	_, err := New(f).Inspect(context.Background(), host)
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("error = %v", err)
	}
}

func TestNoPrivateKeyMaterialInStateOrErrors(t *testing.T) {
	f := labFake(t)
	pt.PoisonOutputs(f)
	st, err := New(f).Inspect(context.Background(), host)
	pt.AssertNoKeyMaterial(t, st, err)
}

func TestCommandsAreUnprivileged(t *testing.T) {
	f := labFake(t)
	if _, err := New(f).Inspect(context.Background(), host); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.Calls() {
		if c.Sudo {
			t.Errorf("caddy inspection used sudo: %q", c)
		}
	}
}

func TestDetect(t *testing.T) {
	if ok, err := New(labFake(t)).Detect(context.Background(), host); err != nil || !ok {
		t.Fatalf("Detect = %v, %v", ok, err)
	}
	if ok, err := New(&transporttest.Fake{}).Detect(context.Background(), host); err != nil || ok {
		t.Fatalf("Detect without caddy = %v, %v", ok, err)
	}
}

func FuzzParseConfig(f *testing.F) {
	f.Add([]byte(`{"apps":{"http":{"servers":{"a":{"listen":[":443"]}}}}}`))
	f.Fuzz(func(_ *testing.T, b []byte) {
		_, _ = parseConfig(b)
		_ = parseVersion(b)
		_ = parseGoVersion(b)
	})
}
