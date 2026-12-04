package nginx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/core/transport/transporttest"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	dt "github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/deploytest"
	pt "github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/plugintest"
)

var applyHost = transport.Host{ID: "web", Address: "web", User: "ostoya"}

func tlsChange(t *testing.T, groups ...string) plan.Change {
	t.Helper()
	after, err := managedFile.Render([]string{"TLSv1.3"}, groups)
	if err != nil {
		t.Fatal(err)
	}
	return plan.Change{ID: "web/" + Name, HostID: "web", Service: Name, Path: ManagedPath, After: after}
}

func TestApplyAndRollbackUseDeployer(t *testing.T) {
	ctx := context.Background()
	c := tlsChange(t, "X25519MLKEM768")
	bare := New(&transporttest.Fake{})
	if _, err := bare.Apply(ctx, applyHost, c); !errors.Is(err, plugins.ErrNotImplemented) {
		t.Fatalf("Apply without deployer = %v", err)
	}
	if err := bare.Rollback(ctx, applyHost, apply.Applied{}); !errors.Is(err, plugins.ErrNotImplemented) {
		t.Fatalf("Rollback without deployer = %v", err)
	}
	f := &transporttest.Fake{Responses: map[string]transport.Result{}}
	pt.ManagedAbsent(f, ManagedPath)
	d := &dt.Fake{Applied: apply.Applied{HostID: "web", Service: Name, Path: ManagedPath, ApplyID: dt.ApplyID}}
	p := New(f, WithDeployer(d))
	a, err := p.Apply(ctx, applyHost, c)
	if err != nil || len(d.Deployed) != 1 {
		t.Fatalf("Apply = %v, deployed %d", err, len(d.Deployed))
	}
	if err := p.Rollback(ctx, applyHost, a); err != nil || len(d.Restored) != 1 {
		t.Fatalf("Rollback = %v, restored %d", err, len(d.Restored))
	}
}

func TestVerify(t *testing.T) {
	check := func(offered tls.CurveID, c plan.Change) error {
		s := httptest.NewUnstartedServer(http.NotFoundHandler())
		s.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{offered}}
		s.StartTLS()
		defer s.Close()
		p := New(&transporttest.Fake{}, WithEndpoint(func(transport.Host) (string, string) {
			return s.Listener.Addr().String(), "example.com"
		}))
		p.tls.Roots = x509.NewCertPool()
		p.tls.Roots.AddCert(s.Certificate())
		p.tls.Window, p.tls.Interval = 500*time.Millisecond, 10*time.Millisecond
		return p.Verify(context.Background(), applyHost, c)
	}
	c := tlsChange(t, "X25519MLKEM768", "X25519")
	if err := check(tls.X25519MLKEM768, c); err != nil {
		t.Errorf("hybrid server: %v", err)
	}
	if err := check(tls.X25519, c); !errors.Is(err, plugins.ErrUnhealthy) {
		t.Errorf("server without the hybrid: %v", err)
	}
	// Without a hybrid in the file the first listed group is required.
	if err := check(tls.X25519, tlsChange(t, "X25519")); err != nil {
		t.Errorf("classical file: %v", err)
	}
	bad := c
	bad.After = []byte("include /tmp/x;\n")
	if err := check(tls.X25519MLKEM768, bad); !errors.Is(err, plugins.ErrInvalidChange) {
		t.Errorf("foreign content: %v", err)
	}
}
