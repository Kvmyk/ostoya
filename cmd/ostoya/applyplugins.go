package main

import (
	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/caddy"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/nginx"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/sshd"
)

// endpointFunc returns the TLS address and server name that the nginx and
// Caddy health checks connect to for a host.
type endpointFunc func(transport.Host) (addr, serverName string)

// cryptoPluginsFor returns the plugins that deploy changes: sshd, nginx and
// Caddy. Each must deploy through d, the engine of the running transaction,
// and the TLS plugins check health at ep (docs/adr/0011).
//
// The plugin options that carry d and ep, sshd.WithDeployer,
// nginx.WithDeployer, nginx.WithEndpoint, caddy.WithDeployer and
// caddy.WithEndpoint, belong to the K3 plugin work and are wired here once
// they exist:
//
//	sshd.New(conn, sshd.WithDeployer(d)),
//	nginx.New(conn, nginx.WithDeployer(d), nginx.WithEndpoint(ep)),
//	caddy.New(conn, caddy.WithDeployer(d), caddy.WithEndpoint(ep)),
//
// Until then the plugins have no deployer, their Apply returns
// plugins.ErrNotImplemented, and every apply stops before a host is changed.
func cryptoPluginsFor(conn transport.Connector, d apply.Deployer, ep endpointFunc) []plugins.Plugin {
	_, _ = d, ep
	return []plugins.Plugin{sshd.New(conn), nginx.New(conn), caddy.New(conn)}
}

// applyPlugins indexes cryptoPluginsFor by service name.
func applyPlugins(conn transport.Connector, d apply.Deployer, ep endpointFunc) map[string]apply.Plugin {
	out := map[string]apply.Plugin{}
	for _, p := range cryptoPluginsFor(conn, d, ep) {
		out[p.Name()] = p
	}
	return out
}
