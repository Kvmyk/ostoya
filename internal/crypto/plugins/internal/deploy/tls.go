package deploy

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	"github.com/Kvmyk/ostoya/internal/crypto/probe"
)

// TLSCheck is the health check of a TLS service. The zero value probes port
// 443 of the host with the system roots.
type TLSCheck struct {
	// Endpoint returns the address to dial and the server name to verify.
	Endpoint func(transport.Host) (addr, serverName string)
	// Roots replaces the system roots; certificates are always verified.
	Roots            *x509.CertPool
	Window, Interval time.Duration
}

// TLSExpect describes what the managed file configures.
type TLSExpect struct {
	TLS12, TLS13 bool
	// Groups must each be accepted in a handshake of its own.
	Groups []tls.CurveID
}

// RequiredGroups returns the hybrid groups among groups, in order. Without a
// hybrid it returns the first group.
func RequiredGroups(groups []tls.CurveID) []tls.CurveID {
	var out []tls.CurveID
	for _, g := range groups {
		switch g {
		case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
			out = append(out, g)
		}
	}
	if len(out) == 0 && len(groups) > 0 {
		out = groups[:1]
	}
	return out
}

func (c *TLSCheck) endpoint(h transport.Host) (string, string) {
	if c.Endpoint != nil {
		return c.Endpoint(h)
	}
	if h.Address == "" {
		return "", ""
	}
	return net.JoinHostPort(h.Address, "443"), h.Address
}

// Verify opens new TLS connections to the endpoint of h. Every group of want
// must be accepted with the newest listed protocol. If the file drops TLS
// 1.2, a server that still accepts it has not taken the file into effect.
func (c *TLSCheck) Verify(ctx context.Context, h transport.Host, want TLSExpect) error {
	if len(want.Groups) == 0 || (!want.TLS12 && !want.TLS13) {
		return fmt.Errorf("%w: no protocol or group that can be probed", plugins.ErrInvalidChange)
	}
	addr, name := c.endpoint(h)
	if addr == "" || name == "" {
		return errors.New("TLS health check: no endpoint address or server name")
	}
	version := uint16(tls.VersionTLS13)
	if !want.TLS13 {
		version = tls.VersionTLS12
	}
	versions := []uint16{version}
	if want.TLS13 && !want.TLS12 {
		versions = append(versions, tls.VersionTLS12)
	}
	return Retry(ctx, c.Window, c.Interval, func(ctx context.Context) error {
		res, err := probe.ProbeTLS(ctx, addr, probe.TLSOptions{ServerName: name, RootCAs: c.Roots, Versions: versions, Groups: want.Groups})
		if err != nil {
			return fmt.Errorf("TLS health check of %s: %w", addr, err)
		}
		accepted := map[tls.CurveID]bool{}
		for _, t := range res.Trials {
			if t.Outcome != probe.Accepted {
				continue
			}
			if t.RequestedVersion != version {
				return fmt.Errorf("TLS health check of %s: %s is still accepted", addr, tls.VersionName(t.RequestedVersion))
			}
			accepted[t.RequestedGroup] = true
		}
		for _, g := range want.Groups {
			if !accepted[g] {
				return fmt.Errorf("TLS health check of %s: no verified %s handshake with group %s", addr, tls.VersionName(version), g)
			}
		}
		return nil
	})
}
