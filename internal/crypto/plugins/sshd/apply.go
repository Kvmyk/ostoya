package sshd

import (
	"context"
	"fmt"
	"net"
	"slices"
	"strconv"

	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/deploy"
	"github.com/Kvmyk/ostoya/internal/crypto/probe"
)

// Option configures the plugin.
type Option func(*Plugin)

// WithDeployer enables Apply and Rollback through d.
func WithDeployer(d apply.Deployer) Option { return func(p *Plugin) { p.deployer = d } }

var target = deploy.Target{Service: Name, File: managedFile}

// loginCheck proves that a new session can run commands. It needs no root.
var loginCheck = transport.Command{Path: "/bin/true"}

// Apply re-validates c against the host and deploys it transactionally.
func (p *Plugin) Apply(ctx context.Context, h transport.Host, c plan.Change) (apply.Applied, error) {
	return deploy.Apply(ctx, p.deployer, p.conn, target, h, c)
}

// Rollback restores the managed file as it was before a.
func (p *Plugin) Rollback(ctx context.Context, h transport.Host, a apply.Applied) error {
	return deploy.Rollback(ctx, p.deployer, target, h, a)
}

// Verify checks over new connections, without changing anything, that sshd
// offers exactly the key exchanges of c in order and that a new session
// authenticates and runs a command.
func (p *Plugin) Verify(ctx context.Context, h transport.Host, c plan.Change) error {
	lists, err := target.Check(h, c)
	if err != nil {
		return err
	}
	if h.Address == "" {
		return fmt.Errorf("sshd: verify %s: the host has no address", h.ID)
	}
	port := h.Port
	if port == 0 {
		port = 22
	}
	addr := net.JoinHostPort(h.Address, strconv.Itoa(int(port)))
	err = deploy.Retry(ctx, p.window, p.interval, func(ctx context.Context) error {
		if err := checkOffer(ctx, addr, lists[0]); err != nil {
			return err
		}
		return p.checkLogin(ctx, h)
	})
	if err != nil {
		return fmt.Errorf("sshd: verify %s: %w", h.ID, err)
	}
	return nil
}

func checkOffer(ctx context.Context, addr string, want []string) error {
	res, err := probe.ProbeSSH(ctx, addr)
	if err != nil {
		return fmt.Errorf("probe key exchanges: %w", err)
	}
	// Extension markers share the list but are not key exchanges.
	offered := slices.DeleteFunc(slices.Clone(res.Kex), func(s string) bool {
		return s == "ext-info-s" || s == "kex-strict-s-v00@openssh.com"
	})
	if !slices.Equal(offered, want) {
		return fmt.Errorf("%w: sshd does not offer exactly the configured key exchanges", plugins.ErrUnhealthy)
	}
	return nil
}

func (p *Plugin) checkLogin(ctx context.Context, h transport.Host) error {
	e, err := p.conn.Open(ctx, h)
	if err != nil {
		err = fmt.Errorf("new session: %w", err)
		// A rejected login or host key will not change by asking again, and
		// repeated attempts can get the controller penalised or banned.
		if !deploy.NetworkFailure(err) {
			return deploy.Final(err)
		}
		return err
	}
	defer func() { _ = e.Close() }()
	res, err := e.Run(ctx, loginCheck)
	if err != nil {
		return fmt.Errorf("new session: %w", err)
	}
	if res.ExitCode != 0 {
		return fmt.Errorf("%w: command in the new session exited with status %d", plugins.ErrUnhealthy, res.ExitCode)
	}
	return nil
}
