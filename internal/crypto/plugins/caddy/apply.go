package caddy

import (
	"context"
	"crypto/tls"
	"fmt"
	"slices"

	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/deploy"
)

// Option configures the plugin.
type Option func(*Plugin)

// WithDeployer enables Apply and Rollback through d.
func WithDeployer(d apply.Deployer) Option { return func(p *Plugin) { p.deployer = d } }

// WithEndpoint sets the address and server name the health check of a host
// uses. The default is port 443 of the host address.
func WithEndpoint(f func(transport.Host) (addr, serverName string)) Option {
	return func(p *Plugin) { p.tls.Endpoint = f }
}

var target = deploy.Target{Service: Name, File: managedFile}

// curveIDs maps the curve names of the managed file to TLS groups.
var curveIDs = map[string]tls.CurveID{
	"x25519mlkem768": tls.X25519MLKEM768,
	"x25519":         tls.X25519,
	"secp256r1":      tls.CurveP256,
	"secp384r1":      tls.CurveP384,
	"secp521r1":      tls.CurveP521,
}

// Apply re-validates c against the host and deploys it transactionally.
func (p *Plugin) Apply(ctx context.Context, h transport.Host, c plan.Change) (apply.Applied, error) {
	return deploy.Apply(ctx, p.deployer, p.conn, target, h, c)
}

// Rollback restores the managed file as it was before a.
func (p *Plugin) Rollback(ctx context.Context, h transport.Host, a apply.Applied) error {
	return deploy.Rollback(ctx, p.deployer, target, h, a)
}

// Verify checks over new connections, without changing anything, that Caddy
// completes a verified handshake with each hybrid group of c and no longer
// accepts TLS 1.2 if c drops it.
func (p *Plugin) Verify(ctx context.Context, h transport.Host, c plan.Change) error {
	lists, err := target.Check(h, c)
	if err != nil {
		return err
	}
	var groups []tls.CurveID
	for _, token := range lists[1] {
		if g, ok := curveIDs[token]; ok {
			groups = append(groups, g)
		}
	}
	want := deploy.TLSExpect{
		// The file names the lowest protocol; the highest is always TLS 1.3.
		TLS12:  slices.Contains(lists[0], "tls1.2"),
		TLS13:  true,
		Groups: deploy.RequiredGroups(groups),
	}
	if err := p.tls.Verify(ctx, h, want); err != nil {
		return fmt.Errorf("caddy: verify %s: %w", h.ID, err)
	}
	return nil
}
