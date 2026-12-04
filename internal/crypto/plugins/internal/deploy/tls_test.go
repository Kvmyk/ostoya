package deploy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
)

func server(t *testing.T, minVersion uint16, groups ...tls.CurveID) *TLSCheck {
	t.Helper()
	s := httptest.NewUnstartedServer(http.NotFoundHandler())
	s.TLS = &tls.Config{MinVersion: minVersion, CurvePreferences: groups} // #nosec G402 -- test server.
	s.StartTLS()
	t.Cleanup(s.Close)
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	addr := s.Listener.Addr().String()
	return &TLSCheck{
		Endpoint: func(transport.Host) (string, string) { return addr, "example.com" },
		Roots:    pool, Window: 500 * time.Millisecond, Interval: 10 * time.Millisecond,
	}
}

func TestTLSCheck(t *testing.T) {
	ctx := context.Background()
	hybrid := TLSExpect{TLS13: true, Groups: []tls.CurveID{tls.X25519MLKEM768}}
	good := server(t, tls.VersionTLS13, tls.X25519MLKEM768, tls.X25519)
	if err := good.Verify(ctx, host, hybrid); err != nil {
		t.Errorf("hybrid server: %v", err)
	}
	if err := server(t, tls.VersionTLS13, tls.X25519).Verify(ctx, host, hybrid); !errors.Is(err, plugins.ErrUnhealthy) {
		t.Errorf("classical server: %v", err)
	}

	// The managed file drops TLS 1.2, so a server still accepting it has not
	// taken the file into effect.
	old := server(t, tls.VersionTLS12, tls.X25519MLKEM768, tls.X25519)
	if err := old.Verify(ctx, host, hybrid); !errors.Is(err, plugins.ErrUnhealthy) {
		t.Errorf("TLS 1.2 still accepted: %v", err)
	}
	kept := hybrid
	kept.TLS12 = true
	if err := old.Verify(ctx, host, kept); err != nil {
		t.Errorf("TLS 1.2 listed: %v", err)
	}

	// Certificates are always verified.
	untrusted := server(t, tls.VersionTLS13, tls.X25519MLKEM768)
	untrusted.Roots = x509.NewCertPool()
	if err := untrusted.Verify(ctx, host, hybrid); !errors.Is(err, plugins.ErrUnhealthy) {
		t.Errorf("untrusted certificate: %v", err)
	}
	wrongName := server(t, tls.VersionTLS13, tls.X25519MLKEM768)
	endpoint := wrongName.Endpoint
	wrongName.Endpoint = func(h transport.Host) (string, string) { a, _ := endpoint(h); return a, "wrong.invalid" }
	if err := wrongName.Verify(ctx, host, hybrid); !errors.Is(err, plugins.ErrUnhealthy) {
		t.Errorf("wrong name: %v", err)
	}

	if err := good.Verify(ctx, host, TLSExpect{TLS13: true}); !errors.Is(err, plugins.ErrInvalidChange) {
		t.Errorf("no groups: %v", err)
	}
}

func TestDefaultEndpoint(t *testing.T) {
	addr, name := (&TLSCheck{}).endpoint(transport.Host{Address: "web.example"})
	if addr != "web.example:443" || name != "web.example" {
		t.Errorf("endpoint = %q %q", addr, name)
	}
}
