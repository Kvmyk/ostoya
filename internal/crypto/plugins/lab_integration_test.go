//go:build integration

package plugins_test

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/caddy"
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
		},
		{
			service: "ssh-new", plugin: sshd.New(conn), versionPrefix: "OpenSSH_10.",
			want:   []string{"ssh-kex:mlkem768x25519-sha256", "ssh-kex:curve25519-sha256", "ssh-hostkey:ssh-ed25519:256", "ssh-mac:hmac-sha1"},
			absent: []string{"ssh-kex:diffie-hellman-group14-sha256"},
		},
		{
			service: "nginx-old", plugin: nginx.New(conn), versionPrefix: "nginx/1.22.1; OpenSSL 3.0.",
			want: []string{"tls-proto:TLSv1.2", "tls-proto:TLSv1.3", "cert-key:ecdsa:256"},
		},
		{
			service: "nginx-new", plugin: nginx.New(conn), versionPrefix: "nginx/1.26.3; OpenSSL 3.5.",
			want: []string{"tls-proto:TLSv1.2", "tls-proto:TLSv1.3", "cert-key:ecdsa:256"},
		},
		{
			service: "caddy", plugin: caddy.New(conn), versionPrefix: "Caddy v2.10.",
			want: []string{"tls-proto:TLSv1.2", "tls-proto:TLSv1.3"}, noFingerprints: true,
		},
		{
			service: "wg-a", plugin: wireguard.New(conn), versionPrefix: "wireguard-tools v",
			want: []string{"wg-psk:absent"},
		},
		{
			service: "wg-b", plugin: wireguard.New(conn), versionPrefix: "wireguard-tools v",
			want: []string{"wg-psk:absent"},
		},
	}
	for _, c := range cases {
		t.Run(c.service, func(t *testing.T) {
			st := inspect(t, c)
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
