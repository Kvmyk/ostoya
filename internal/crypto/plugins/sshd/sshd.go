package sshd

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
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
const Name = "sshd"

var (
	sshdPaths   = []string{"/usr/sbin/sshd", "/usr/local/sbin/sshd"}
	sshPaths    = []string{"/usr/bin/ssh", "/usr/local/bin/ssh"}
	keygenPaths = []string{"/usr/bin/ssh-keygen", "/usr/local/bin/ssh-keygen"}

	// safePath limits host key paths taken from sshd -T before they are
	// passed as arguments.
	safePath = regexp.MustCompile(`^/[A-Za-z0-9._@+/-]+$`)
)

// Plugin inspects the OpenSSH server.
type Plugin struct {
	conn transport.Connector
}

var _ plugins.Plugin = (*Plugin)(nil)

// New returns the sshd plugin using c to reach hosts.
func New(c transport.Connector) *Plugin { return &Plugin{conn: c} }

// Name returns "sshd".
func (*Plugin) Name() string { return Name }

// Detect reports whether an OpenSSH server binary is installed.
func (p *Plugin) Detect(ctx context.Context, h transport.Host) (bool, error) {
	e, err := p.conn.Open(ctx, h)
	if err != nil {
		return false, fmt.Errorf("sshd: detect on %s: %w", h.ID, err)
	}
	defer func() { _ = e.Close() }()
	_, res, err := hostcmd.Find(ctx, e, sshdPaths, "-V")
	if errors.Is(err, hostcmd.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("sshd: detect on %s: %w", h.ID, err)
	}
	_, _, ok := parseVersion(hostcmd.Output(res))
	return ok, nil
}

// Inspect reads the effective server configuration with "sudo sshd -T",
// the host key fingerprints from the public key files and the algorithms
// supported by the installed OpenSSH. Private host keys are never read. The
// managed drop-in file is read only if it holds nothing but Ostoya's template.
func (p *Plugin) Inspect(ctx context.Context, h transport.Host) (inventory.State, error) {
	e, err := p.conn.Open(ctx, h)
	if err != nil {
		return inventory.State{}, fmt.Errorf("sshd: inspect %s: %w", h.ID, err)
	}
	defer func() { _ = e.Close() }()

	sshd, res, err := hostcmd.Find(ctx, e, sshdPaths, "-V")
	if err != nil {
		return inventory.State{}, fmt.Errorf("sshd: inspect %s: %w", h.ID, err)
	}
	openssh, openssl, ok := parseVersion(hostcmd.Output(res))
	if !ok {
		return inventory.State{}, fmt.Errorf("sshd: inspect %s: unrecognised sshd -V output", h.ID)
	}
	version := openssh
	if openssl != "" {
		version += "; OpenSSL " + openssl
	}

	file, err := managedFile.Inspect(ctx, e)
	if err != nil {
		return inventory.State{}, fmt.Errorf("sshd: inspect %s: %w", h.ID, err)
	}

	res, err = hostcmd.Run(ctx, e, transport.Command{Path: sshd, Args: []string{"-T"}, Sudo: true})
	if err != nil {
		return inventory.State{}, fmt.Errorf("sshd: inspect %s: %w", h.ID, err)
	}
	cfg := parseConfig(res.Stdout)

	keys, err := hostKeys(ctx, e, cfg.hostKeys)
	if err != nil {
		return inventory.State{}, fmt.Errorf("sshd: inspect %s: %w", h.ID, err)
	}
	supported, err := supportedAlgorithms(ctx, e)
	if err != nil {
		return inventory.State{}, fmt.Errorf("sshd: inspect %s: %w", h.ID, err)
	}

	st := inventory.State{HostID: h.ID, Service: Name, Version: version, ManagedFile: file}
	st.Algorithms = append(st.Algorithms, hostcmd.Prefixed("ssh-kex", cfg.kex)...)
	st.Algorithms = append(st.Algorithms, hostcmd.Prefixed("ssh-cipher", cfg.ciphers)...)
	st.Algorithms = append(st.Algorithms, hostcmd.Prefixed("ssh-mac", cfg.macs)...)
	st.Algorithms = append(st.Algorithms, effectiveHostKeyAlgorithms(cfg.hostKeyAlgorithms, keys)...)
	st.SupportedAlgorithms = supported
	for _, k := range keys {
		st.PublicFingerprints = append(st.PublicFingerprints, k.fingerprint)
	}
	return st, nil
}

// Plan writes the profile's key exchanges that the installed OpenSSH
// supports to ManagedPath. Host key differences become pending actions.
// It does not contact the host and never proposes a weaker configuration:
// if the profile cannot be met it returns a *plugins.LevelError.
func (*Plugin) Plan(ctx context.Context, s inventory.State, p policy.Profile) ([]plan.Change, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return planSSHD(s, p)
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

// parseVersion reads "OpenSSH_10.0p2 Debian-7, OpenSSL 3.5.9 29 Sep 2026"
// and returns "OpenSSH_10.0p2" and "3.5.9".
func parseVersion(out []byte) (openssh, openssl string, ok bool) {
	for _, l := range hostcmd.Lines(out) {
		if !strings.HasPrefix(l, "OpenSSH_") {
			continue
		}
		parts := strings.Split(l, ", ")
		openssh = strings.Fields(parts[0])[0]
		if len(parts) > 1 {
			if f := strings.Fields(parts[1]); len(f) >= 2 && f[0] == "OpenSSL" {
				openssl = f[1]
			}
		}
		return openssh, openssl, true
	}
	return "", "", false
}

type config struct {
	kex, ciphers, macs, hostKeyAlgorithms []string
	hostKeys                              []string
}

// parseConfig reads the "keyword value" lines printed by sshd -T.
func parseConfig(out []byte) config {
	var c config
	for _, l := range hostcmd.Lines(out) {
		key, val, ok := strings.Cut(l, " ")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch strings.ToLower(key) {
		case "kexalgorithms":
			c.kex = splitList(val)
		case "ciphers":
			c.ciphers = splitList(val)
		case "macs":
			c.macs = splitList(val)
		case "hostkeyalgorithms":
			c.hostKeyAlgorithms = splitList(val)
		case "hostkey":
			c.hostKeys = append(c.hostKeys, val)
		}
	}
	return c
}

func splitList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); hostcmd.ValidName(s) {
			out = append(out, s)
		}
	}
	return out
}

type hostKey struct {
	bits        int
	fingerprint string
	keyType     string // as printed by ssh-keygen -l: RSA, ECDSA, ED25519, DSA
}

// hostKeys fingerprints the public half of each configured host key. Only
// "<path>.pub" is passed to ssh-keygen, so private keys are never read.
func hostKeys(ctx context.Context, e transport.Executor, paths []string) ([]hostKey, error) {
	var keys []hostKey
	keygen := ""
	for _, p := range paths {
		if !safePath.MatchString(p) || strings.Contains(p, "..") {
			continue
		}
		pub := p + ".pub"
		var res transport.Result
		var err error
		if keygen == "" {
			keygen, res, err = hostcmd.Find(ctx, e, keygenPaths, "-lf", pub)
			if errors.Is(err, hostcmd.ErrNotFound) {
				return nil, nil
			}
		} else {
			res, err = hostcmd.Try(ctx, e, transport.Command{Path: keygen, Args: []string{"-lf", pub}})
		}
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			continue
		}
		if k, ok := parseKeygen(res.Stdout); ok {
			keys = append(keys, k)
		}
	}
	return keys, nil
}

// parseKeygen reads "256 SHA256:abc comment (ED25519)".
func parseKeygen(out []byte) (hostKey, bool) {
	lines := hostcmd.Lines(out)
	if len(lines) != 1 {
		return hostKey{}, false
	}
	f := strings.Fields(lines[0])
	if len(f) < 3 {
		return hostKey{}, false
	}
	bits, err := strconv.Atoi(f[0])
	if err != nil || bits <= 0 || !strings.HasPrefix(f[1], "SHA256:") {
		return hostKey{}, false
	}
	last := f[len(f)-1]
	if !strings.HasPrefix(last, "(") || !strings.HasSuffix(last, ")") {
		return hostKey{}, false
	}
	return hostKey{bits: bits, fingerprint: f[1], keyType: strings.Trim(last, "()")}, true
}

// keyTypeOf maps a plain (non-certificate) host key algorithm to the key
// type printed by ssh-keygen and, for ECDSA, the curve size.
func keyTypeOf(alg string) (keyType string, bits int, ok bool) {
	switch alg {
	case "ssh-ed25519":
		return "ED25519", 0, true
	case "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa":
		return "RSA", 0, true
	case "ssh-dss":
		return "DSA", 0, true
	case "ecdsa-sha2-nistp256":
		return "ECDSA", 256, true
	case "ecdsa-sha2-nistp384":
		return "ECDSA", 384, true
	case "ecdsa-sha2-nistp521":
		return "ECDSA", 521, true
	}
	return "", 0, false
}

// effectiveHostKeyAlgorithms keeps the allowed host key algorithms that a
// loaded host key can serve, as "ssh-hostkey:<alg>:<bits>". Certificate
// algorithms need a HostCertificate and are left to the SSH CA plugin.
func effectiveHostKeyAlgorithms(allowed []string, keys []hostKey) []string {
	var out []string
	for _, alg := range allowed {
		kt, curve, ok := keyTypeOf(alg)
		if !ok {
			continue
		}
		for _, k := range keys {
			if k.keyType == kt && (curve == 0 || curve == k.bits) {
				out = append(out, "ssh-hostkey:"+alg+":"+strconv.Itoa(k.bits))
				break
			}
		}
	}
	return out
}

// supportedAlgorithms lists what the installed OpenSSH can negotiate, using
// the ssh client of the same build.
func supportedAlgorithms(ctx context.Context, e transport.Executor) ([]string, error) {
	queries := []struct{ query, category string }{
		{"kex", "ssh-kex"}, {"cipher", "ssh-cipher"}, {"mac", "ssh-mac"}, {"key-sig", "ssh-hostkey"},
	}
	var out []string
	ssh := ""
	for _, q := range queries {
		var res transport.Result
		var err error
		if ssh == "" {
			ssh, res, err = hostcmd.Find(ctx, e, sshPaths, "-Q", q.query)
			if errors.Is(err, hostcmd.ErrNotFound) {
				return nil, nil
			}
		} else {
			res, err = hostcmd.Try(ctx, e, transport.Command{Path: ssh, Args: []string{"-Q", q.query}})
		}
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			continue
		}
		out = append(out, hostcmd.Prefixed(q.category, hostcmd.Lines(res.Stdout))...)
	}
	return out, nil
}
