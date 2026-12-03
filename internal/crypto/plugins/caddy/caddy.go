package caddy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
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
const Name = "caddy"

// Caddyfile is the configuration path used by the official packages and
// images.
const Caddyfile = "/etc/caddy/Caddyfile"

var caddyPaths = []string{"/usr/bin/caddy", "/usr/local/bin/caddy"}

// Plugin inspects TLS settings of Caddy.
type Plugin struct {
	conn transport.Connector
}

var _ plugins.Plugin = (*Plugin)(nil)

// New returns the Caddy plugin using c to reach hosts.
func New(c transport.Connector) *Plugin { return &Plugin{conn: c} }

// Name returns "caddy".
func (*Plugin) Name() string { return Name }

// Detect reports whether Caddy is installed.
func (p *Plugin) Detect(ctx context.Context, h transport.Host) (bool, error) {
	e, err := p.conn.Open(ctx, h)
	if err != nil {
		return false, fmt.Errorf("caddy: detect on %s: %w", h.ID, err)
	}
	defer func() { _ = e.Close() }()
	_, res, err := hostcmd.Find(ctx, e, caddyPaths, "version")
	if errors.Is(err, hostcmd.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("caddy: detect on %s: %w", h.ID, err)
	}
	return res.ExitCode == 0 && parseVersion(res.Stdout) != "", nil
}

// Inspect reads the Caddy and Go versions (Caddy uses Go crypto/tls) and the
// TLS settings of the adapted Caddyfile. Only TLS fields are extracted from
// the adapted JSON, which may contain other secrets and is never stored.
func (p *Plugin) Inspect(ctx context.Context, h transport.Host) (inventory.State, error) {
	e, err := p.conn.Open(ctx, h)
	if err != nil {
		return inventory.State{}, fmt.Errorf("caddy: inspect %s: %w", h.ID, err)
	}
	defer func() { _ = e.Close() }()

	caddy, res, err := hostcmd.Find(ctx, e, caddyPaths, "version")
	if err != nil {
		return inventory.State{}, fmt.Errorf("caddy: inspect %s: %w", h.ID, err)
	}
	v := parseVersion(res.Stdout)
	if res.ExitCode != 0 || v == "" {
		return inventory.State{}, fmt.Errorf("caddy: inspect %s: unrecognised caddy version output", h.ID)
	}
	version := "Caddy " + v
	res, err = hostcmd.Try(ctx, e, transport.Command{Path: caddy, Args: []string{"build-info"}})
	if err != nil {
		return inventory.State{}, fmt.Errorf("caddy: inspect %s: %w", h.ID, err)
	}
	if g := parseGoVersion(res.Stdout); res.ExitCode == 0 && g != "" {
		version += "; Go " + g
	}

	file, err := managedFile.Inspect(ctx, e)
	if err != nil {
		return inventory.State{}, fmt.Errorf("caddy: inspect %s: %w", h.ID, err)
	}
	res, err = hostcmd.Run(ctx, e, transport.Command{Path: caddy, Args: []string{"adapt", "--config", Caddyfile}})
	if err != nil {
		return inventory.State{}, fmt.Errorf("caddy: inspect %s: %w", h.ID, err)
	}
	tls, err := parseConfig(res.Stdout)
	if err != nil {
		return inventory.State{}, fmt.Errorf("caddy: inspect %s: %w", h.ID, err)
	}
	st := inventory.State{HostID: h.ID, Service: Name, Version: version, ManagedFile: file}
	st.Algorithms = append(st.Algorithms, hostcmd.Prefixed("tls-proto", tls.protocols)...)
	st.Algorithms = append(st.Algorithms, hostcmd.Prefixed("tls-group", tls.groups)...)
	st.Algorithms = append(st.Algorithms, hostcmd.Prefixed("tls-cipher", tls.ciphers)...)
	for _, k := range tls.certKeys {
		if !slices.Contains(st.Algorithms, "cert-key:"+k) {
			st.Algorithms = append(st.Algorithms, "cert-key:"+k)
		}
	}
	return st, nil
}

// Plan writes the profile's TLS protocols and curves that Caddy and its Go
// version support to ManagedPath. Certificates stay a pending action.
// It does not contact the host and never proposes a weaker configuration:
// if the profile cannot be met it returns a *plugins.LevelError.
func (*Plugin) Plan(ctx context.Context, s inventory.State, p policy.Profile) ([]plan.Change, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return planCaddy(s, p)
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

// parseVersion reads "v2.10.2 h1:..." and returns "v2.10.2".
func parseVersion(out []byte) string {
	for _, l := range hostcmd.Lines(out) {
		if f := strings.Fields(l); strings.HasPrefix(f[0], "v2.") && hostcmd.ValidName(f[0]) {
			return f[0]
		}
	}
	return ""
}

// parseGoVersion reads the "go\tgo1.25.0" line of caddy build-info.
func parseGoVersion(out []byte) string {
	for _, l := range hostcmd.Lines(out) {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "go" && strings.HasPrefix(f[1], "go") {
			return strings.TrimPrefix(f[1], "go")
		}
	}
	return ""
}

// caddyConfig is the subset of the Caddy JSON configuration that carries TLS
// settings. Unknown fields are ignored.
type caddyConfig struct {
	Apps struct {
		HTTP struct {
			Servers map[string]struct {
				Listen         []string `json:"listen"`
				TLSConnPolices []struct {
					Curves       []string `json:"curves"`
					ProtocolMin  string   `json:"protocol_min"`
					ProtocolMax  string   `json:"protocol_max"`
					CipherSuites []string `json:"cipher_suites"`
				} `json:"tls_connection_policies"`
				AutomaticHTTPS struct {
					Disable bool `json:"disable"`
				} `json:"automatic_https"`
			} `json:"servers"`
		} `json:"http"`
		TLS struct {
			Automation struct {
				Policies []struct {
					KeyType string `json:"key_type"`
				} `json:"policies"`
			} `json:"automation"`
		} `json:"tls"`
	} `json:"apps"`
}

type tlsSettings struct {
	protocols, groups, ciphers, certKeys []string
}

// Caddy supports only TLS 1.2 and 1.3; its defaults are protocol_min tls1.2
// and protocol_max tls1.3 (https://caddyserver.com/docs/json/apps/http/servers/tls_connection_policies/).
var caddyProtocols = []string{"TLSv1.2", "TLSv1.3"}

// parseConfig extracts TLS settings from adapted Caddy JSON. Groups are
// reported only when configured; Caddy's defaults follow its Go version and
// are measured by the TLS probe.
func parseConfig(b []byte) (tlsSettings, error) {
	var cfg caddyConfig
	if err := json.Unmarshal(b, &cfg); err != nil {
		return tlsSettings{}, errors.New("adapted configuration is not valid JSON")
	}
	var s tlsSettings
	for _, name := range sortedKeys(cfg.Apps.HTTP.Servers) {
		srv := cfg.Apps.HTTP.Servers[name]
		usesTLS := len(srv.TLSConnPolices) > 0 || (!srv.AutomaticHTTPS.Disable && listensOn443(srv.Listen))
		if !usesTLS {
			continue
		}
		if len(srv.TLSConnPolices) == 0 {
			s.protocols = append(s.protocols, caddyProtocols...)
		}
		for _, p := range srv.TLSConnPolices {
			s.protocols = append(s.protocols, protocolRange(p.ProtocolMin, p.ProtocolMax)...)
			for _, c := range p.Curves {
				s.groups = append(s.groups, hostcmd.TLSGroup(c))
			}
			s.ciphers = append(s.ciphers, p.CipherSuites...)
		}
	}
	for _, p := range cfg.Apps.TLS.Automation.Policies {
		if k := certKey(p.KeyType); k != "" {
			s.certKeys = append(s.certKeys, k)
		}
	}
	return s, nil
}

func listensOn443(listen []string) bool {
	for _, l := range listen {
		if strings.HasSuffix(l, ":443") {
			return true
		}
	}
	return false
}

func protocolRange(minP, maxP string) []string {
	lo, hi := 0, len(caddyProtocols)-1
	if i := slices.Index(caddyProtocols, hostcmd.TLSProtocol(minP)); minP != "" && i >= 0 {
		lo = i
	}
	if i := slices.Index(caddyProtocols, hostcmd.TLSProtocol(maxP)); maxP != "" && i >= 0 {
		hi = i
	}
	if lo > hi {
		return nil
	}
	return caddyProtocols[lo : hi+1]
}

// certKey maps Caddy key_type values to the cert-key convention.
func certKey(t string) string {
	switch strings.ToLower(t) {
	case "ed25519":
		return "ed25519:256"
	case "p256":
		return "ecdsa:256"
	case "p384":
		return "ecdsa:384"
	case "rsa2048":
		return "rsa:2048"
	case "rsa4096":
		return "rsa:4096"
	}
	return ""
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
