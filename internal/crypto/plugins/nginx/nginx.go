package nginx

import (
	"context"
	"errors"
	"fmt"
	"regexp"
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
const Name = "nginx"

var (
	nginxPaths   = []string{"/usr/sbin/nginx", "/usr/local/sbin/nginx", "/usr/local/nginx/sbin/nginx"}
	opensslPaths = []string{"/usr/bin/openssl", "/usr/local/bin/openssl"}

	// safePath limits certificate paths taken from the configuration before
	// they are passed as arguments. Paths with variables are skipped.
	safePath = regexp.MustCompile(`^/[A-Za-z0-9._@+/-]+$`)
)

// Plugin inspects TLS settings of nginx.
type Plugin struct {
	conn transport.Connector
}

var _ plugins.Plugin = (*Plugin)(nil)

// New returns the nginx plugin using c to reach hosts.
func New(c transport.Connector) *Plugin { return &Plugin{conn: c} }

// Name returns "nginx".
func (*Plugin) Name() string { return Name }

// Detect reports whether nginx is installed.
func (p *Plugin) Detect(ctx context.Context, h transport.Host) (bool, error) {
	e, err := p.conn.Open(ctx, h)
	if err != nil {
		return false, fmt.Errorf("nginx: detect on %s: %w", h.ID, err)
	}
	defer func() { _ = e.Close() }()
	_, res, err := hostcmd.Find(ctx, e, nginxPaths, "-V")
	if errors.Is(err, hostcmd.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("nginx: detect on %s: %w", h.ID, err)
	}
	_, ok := parseVersion(hostcmd.Output(res))
	return ok, nil
}

// Inspect reads the nginx and TLS library versions with "nginx -V", the
// effective TLS directives from "sudo nginx -T" and the public key of each
// certificate. The configuration dump is parsed in memory and never stored;
// certificate private keys are never read.
func (p *Plugin) Inspect(ctx context.Context, h transport.Host) (inventory.State, error) {
	e, err := p.conn.Open(ctx, h)
	if err != nil {
		return inventory.State{}, fmt.Errorf("nginx: inspect %s: %w", h.ID, err)
	}
	defer func() { _ = e.Close() }()

	nginx, res, err := hostcmd.Find(ctx, e, nginxPaths, "-V")
	if err != nil {
		return inventory.State{}, fmt.Errorf("nginx: inspect %s: %w", h.ID, err)
	}
	version, ok := parseVersion(hostcmd.Output(res))
	if !ok {
		return inventory.State{}, fmt.Errorf("nginx: inspect %s: unrecognised nginx -V output", h.ID)
	}
	file, err := managedFile.Inspect(ctx, e)
	if err != nil {
		return inventory.State{}, fmt.Errorf("nginx: inspect %s: %w", h.ID, err)
	}
	res, err = hostcmd.Run(ctx, e, transport.Command{Path: nginx, Args: []string{"-T"}, Sudo: true})
	if err != nil {
		return inventory.State{}, fmt.Errorf("nginx: inspect %s: %w", h.ID, err)
	}
	cfg := parseConfig(res.Stdout)

	st := inventory.State{HostID: h.ID, Service: Name, Version: version, ManagedFile: file}
	st.Algorithms = append(st.Algorithms, hostcmd.Prefixed("tls-proto", cfg.protocols)...)
	st.Algorithms = append(st.Algorithms, hostcmd.Prefixed("tls-group", cfg.groups)...)
	st.Algorithms = append(st.Algorithms, hostcmd.Prefixed("tls-cipher", cfg.ciphers)...)

	keys, fps, err := certificateKeys(ctx, e, cfg.certificates)
	if err != nil {
		return inventory.State{}, fmt.Errorf("nginx: inspect %s: %w", h.ID, err)
	}
	for _, k := range keys {
		if !slices.Contains(st.Algorithms, "cert-key:"+k) {
			st.Algorithms = append(st.Algorithms, "cert-key:"+k)
		}
	}
	st.PublicFingerprints = fps
	return st, nil
}

// Plan writes the profile's TLS protocols and groups that nginx and its
// running OpenSSL support to ManagedPath. Certificates stay a pending action.
// It does not contact the host and never proposes a weaker configuration:
// if the profile cannot be met it returns a *plugins.LevelError.
func (*Plugin) Plan(ctx context.Context, s inventory.State, p policy.Profile) ([]plan.Change, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return planNginx(s, p)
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

// parseVersion reads "nginx version: nginx/1.26.3" and the "built with" line,
// preferring the "running with" library, and returns for example
// "nginx/1.26.3; OpenSSL 3.5.9".
func parseVersion(out []byte) (string, bool) {
	var nginx, lib string
	for _, l := range hostcmd.Lines(out) {
		if v, ok := strings.CutPrefix(l, "nginx version: "); ok {
			nginx = strings.Fields(v + " ")[0]
			continue
		}
		rest, ok := strings.CutPrefix(l, "built with ")
		if !ok {
			continue
		}
		if _, running, ok := strings.Cut(rest, "(running with "); ok {
			rest = running
		}
		if f := strings.Fields(rest); len(f) >= 2 {
			lib = f[0] + " " + f[1]
		}
	}
	if nginx == "" {
		return "", false
	}
	if lib != "" {
		return nginx + "; " + lib, true
	}
	return nginx, true
}

type config struct {
	protocols, groups, ciphers, certificates []string
}

// parseConfig extracts the TLS directives from "nginx -T" output across all
// contexts (http, server, stream, mail). Values only from explicit
// directives are reported; built-in defaults are measured by the TLS probe.
func parseConfig(out []byte) config {
	var c config
	var curves, confGroups []string
	for _, d := range directives(string(out)) {
		if len(d) < 2 {
			continue
		}
		switch d[0] {
		case "ssl_protocols":
			for _, p := range d[1:] {
				c.protocols = append(c.protocols, hostcmd.TLSProtocol(p))
			}
		case "ssl_ecdh_curve":
			if !strings.EqualFold(d[1], "auto") {
				curves = append(curves, hostcmd.TLSGroupList(d[1])...)
			}
		case "ssl_conf_command":
			if len(d) < 3 {
				continue
			}
			switch strings.ToLower(d[1]) {
			case "groups", "curves":
				confGroups = append(confGroups, hostcmd.TLSGroupList(d[2])...)
			case "ciphersuites":
				c.ciphers = append(c.ciphers, cipherNames(d[2])...)
			}
		case "ssl_ciphers":
			c.ciphers = append(c.ciphers, cipherNames(d[1])...)
		case "ssl_certificate":
			c.certificates = append(c.certificates, d[1])
		}
	}
	// ssl_conf_command is applied after ssl_ecdh_curve and overrides it.
	c.groups = curves
	if len(confGroups) > 0 {
		c.groups = confGroups
	}
	return c
}

// cipherNames returns the explicit cipher names in an OpenSSL cipher string,
// skipping keywords (HIGH, !aNULL, @STRENGTH, ...).
func cipherNames(v string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ':' || r == ',' || r == ' ' }) {
		if strings.ContainsAny(f[:1], "!-+@") || !strings.ContainsAny(f, "-_") {
			continue
		}
		out = append(out, f)
	}
	return out
}

// directives tokenises nginx configuration text into directives (name and
// arguments). Comments, quoting and escapes follow the nginx syntax; block
// structure is not needed because values from all contexts are collected.
func directives(text string) [][]string {
	var (
		out  [][]string
		cur  []string
		word strings.Builder
		have bool
	)
	flushWord := func() {
		if have {
			cur = append(cur, word.String())
			word.Reset()
			have = false
		}
	}
	flushDirective := func() {
		flushWord()
		if len(cur) > 0 {
			out = append(out, cur)
		}
		cur = nil
	}
	for i := 0; i < len(text); i++ {
		ch := text[i]
		switch {
		case ch == '#' && !have:
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case ch == '"' || ch == '\'':
			quote := ch
			have = true
			for i++; i < len(text) && text[i] != quote; i++ {
				if text[i] == '\\' && i+1 < len(text) {
					i++
				}
				word.WriteByte(text[i])
			}
		case ch == ';':
			flushDirective()
		case ch == '{' || ch == '}':
			flushWord()
			cur = nil
		case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r':
			flushWord()
		case ch == '\\' && i+1 < len(text):
			i++
			word.WriteByte(text[i])
			have = true
		default:
			word.WriteByte(ch)
			have = true
		}
	}
	return out
}

// certificateKeys reads the public key of each certificate with
// "openssl x509 -noout -pubkey". Unreadable certificates are skipped; the TLS
// probe still sees the served certificate.
func certificateKeys(ctx context.Context, e transport.Executor, paths []string) (keys, fps []string, err error) {
	openssl := ""
	seen := map[string]bool{}
	for _, p := range paths {
		if seen[p] || !safePath.MatchString(p) || strings.Contains(p, "..") {
			continue
		}
		seen[p] = true
		args := []string{"x509", "-noout", "-pubkey", "-in", p}
		var res transport.Result
		if openssl == "" {
			openssl, res, err = hostcmd.Find(ctx, e, opensslPaths, args...)
			if errors.Is(err, hostcmd.ErrNotFound) {
				return nil, nil, nil
			}
		} else {
			res, err = hostcmd.Try(ctx, e, transport.Command{Path: openssl, Args: args})
		}
		if err != nil {
			return nil, nil, err
		}
		if res.ExitCode != 0 {
			continue
		}
		if k, fp, ok := hostcmd.CertKeyFromPEM(res.Stdout); ok {
			keys = append(keys, k)
			fps = append(fps, fp)
		}
	}
	return keys, fps, nil
}
