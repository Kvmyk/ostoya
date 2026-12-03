package wireguard

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/Kvmyk/ostoya/internal/core/apply"
	"github.com/Kvmyk/ostoya/internal/core/plan"
	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/internal/hostcmd"
)

// Name is the plugin and inventory service name.
const Name = "wireguard"

var (
	wgPaths = []string{"/usr/bin/wg", "/usr/local/bin/wg"}

	ifaceName = regexp.MustCompile(`^[A-Za-z0-9_=+.-]{1,15}$`)
	publicKey = regexp.MustCompile(`^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$`)

	// ErrUnmaskedKey reports "wg show" output with a private or pre-shared
	// key that was not masked as "(hidden)". The output is discarded.
	ErrUnmaskedKey = errors.New("wg show printed an unmasked key; output discarded")
)

// Plugin inspects WireGuard interfaces.
type Plugin struct {
	conn transport.Connector
}

var _ plugins.Plugin = (*Plugin)(nil)

// New returns the WireGuard plugin using c to reach hosts.
func New(c transport.Connector) *Plugin { return &Plugin{conn: c} }

// Name returns "wireguard".
func (*Plugin) Name() string { return Name }

// Detect reports whether wireguard-tools are installed and at least one
// interface exists.
func (p *Plugin) Detect(ctx context.Context, h transport.Host) (bool, error) {
	e, err := p.conn.Open(ctx, h)
	if err != nil {
		return false, fmt.Errorf("wireguard: detect on %s: %w", h.ID, err)
	}
	defer func() { _ = e.Close() }()
	wg, _, err := hostcmd.Find(ctx, e, wgPaths, "--version")
	if errors.Is(err, hostcmd.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("wireguard: detect on %s: %w", h.ID, err)
	}
	ifaces, err := show(ctx, e, wg)
	if err != nil {
		return false, fmt.Errorf("wireguard: detect on %s: %w", h.ID, err)
	}
	return len(ifaces) > 0, nil
}

// Inspect reads the interfaces with "sudo wg show", whose output masks
// private and pre-shared keys. It never runs "wg show <if> private-key",
// "preshared-keys" or "dump", and the sudo rule allows only "wg show".
func (p *Plugin) Inspect(ctx context.Context, h transport.Host) (inventory.State, error) {
	e, err := p.conn.Open(ctx, h)
	if err != nil {
		return inventory.State{}, fmt.Errorf("wireguard: inspect %s: %w", h.ID, err)
	}
	defer func() { _ = e.Close() }()
	wg, res, err := hostcmd.Find(ctx, e, wgPaths, "--version")
	if err != nil {
		return inventory.State{}, fmt.Errorf("wireguard: inspect %s: %w", h.ID, err)
	}
	version := parseVersion(res.Stdout)
	ifaces, err := show(ctx, e, wg)
	if err != nil {
		return inventory.State{}, fmt.Errorf("wireguard: inspect %s: %w", h.ID, err)
	}

	st := inventory.State{HostID: h.ID, Service: Name, Version: version}
	peers, withPSK := 0, 0
	for _, i := range ifaces {
		if i.publicKey != "" {
			st.PublicFingerprints = append(st.PublicFingerprints, i.name+":"+i.publicKey)
		}
		peers += i.peers
		withPSK += i.peersWithPSK
	}
	// Level 2 needs a PSK on every peer; no peers proves nothing.
	st.Peers = peers
	if peers > 0 && withPSK == peers {
		st.Algorithms = []string{"wg-psk:present"}
	} else {
		st.Algorithms = []string{"wg-psk:absent"}
	}
	return st, nil
}

// Plan reports the preshared keys the profile requires as a pending action
// for both ends of every peer. It never handles key material.
// It does not contact the host and never proposes a weaker configuration:
// if the profile cannot be met it returns a *plugins.LevelError.
func (*Plugin) Plan(ctx context.Context, s inventory.State, p policy.Profile) ([]plan.Change, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return planWireGuard(s, p)
}

// Apply is implemented in stage K3.
func (*Plugin) Apply(context.Context, transport.Host, plan.Change) (apply.Applied, error) {
	return apply.Applied{}, hostcmd.NotImplemented(Name, "apply")
}

// Verify is implemented in stage K3.
func (*Plugin) Verify(context.Context, transport.Host, plan.Change) error {
	return hostcmd.NotImplemented(Name, "verify")
}

// Rollback is implemented in stage K3.
func (*Plugin) Rollback(context.Context, transport.Host, apply.Applied) error {
	return hostcmd.NotImplemented(Name, "rollback")
}

// parseVersion reads "wireguard-tools v1.0.20210914 - https://...".
func parseVersion(out []byte) string {
	for _, l := range hostcmd.Lines(out) {
		if f := strings.Fields(l); len(f) >= 2 && f[0] == "wireguard-tools" && hostcmd.ValidName(f[1]) {
			return f[0] + " " + f[1]
		}
	}
	return ""
}

func show(ctx context.Context, e transport.Executor, wg string) ([]iface, error) {
	res, err := hostcmd.Run(ctx, e, transport.Command{Path: wg, Args: []string{"show"}, Sudo: true})
	if err != nil {
		return nil, err
	}
	return parseShow(res.Stdout)
}

type iface struct {
	name, publicKey     string
	peers, peersWithPSK int
}

// parseShow reads the human-readable "wg show" output. Every private or
// pre-shared key line must read "(hidden)"; otherwise the whole output is
// rejected without quoting it.
func parseShow(out []byte) ([]iface, error) {
	var ifaces []iface
	var cur *iface
	for _, l := range hostcmd.Lines(out) {
		key, val, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		switch key {
		case "private key", "preshared key":
			if val != "(hidden)" {
				return nil, ErrUnmaskedKey
			}
			if key == "preshared key" && cur != nil && cur.peers > 0 {
				cur.peersWithPSK++
			}
		case "interface":
			if !ifaceName.MatchString(val) {
				cur = nil
				continue
			}
			ifaces = append(ifaces, iface{name: val})
			cur = &ifaces[len(ifaces)-1]
		case "public key":
			if cur != nil && cur.peers == 0 && publicKey.MatchString(val) {
				cur.publicKey = val
			}
		case "peer":
			if cur != nil {
				cur.peers++
			}
		}
	}
	return ifaces, nil
}
