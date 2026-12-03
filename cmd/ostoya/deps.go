package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/caddy"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/nginx"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/sshd"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins/wireguard"
	"github.com/Kvmyk/ostoya/internal/crypto/probe"
)

// target is a service to probe over the network, as given with --target.
type target struct {
	Kind string // "ssh" or "tls"
	Host string
	Port uint16
}

// credentials are paths to files on the controller. Only the inspector reads
// them.
type credentials struct {
	IdentityFile   string
	KnownHostsFile string
}

// prober observes one service without logging in. It must honor the deadline of
// the context. HostID and Service of the result may be left empty.
type prober interface {
	Probe(context.Context, target) (inventory.State, error)
}

// inspector logs in to a host and reads the state of every service it finds. It
// must honor the deadline of the context and verify the host key against the
// known hosts file. It may return states together with an error.
type inspector interface {
	Inspect(context.Context, transport.Host, credentials) ([]inventory.State, error)
}

type scanDeps struct {
	prober    prober
	inspector inspector
	now       func() time.Time
}

func defaultDeps() scanDeps {
	return scanDeps{prober: netProber{}, inspector: sshInspector{connect: sshConnector}, now: time.Now}
}

// The TLS probe offers these one by one. Their levels come from the level
// table.
var (
	tlsVersions = []uint16{tls.VersionTLS10, tls.VersionTLS11, tls.VersionTLS12, tls.VersionTLS13}
	tlsGroups   = []tls.CurveID{
		tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521,
		tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
	}
)

// netProber probes services over the network. A nil roots pool means the system
// roots.
type netProber struct{ roots *x509.CertPool }

func (p netProber) Probe(ctx context.Context, t target) (inventory.State, error) {
	address := join(t.Host, t.Port)
	switch t.Kind {
	case "ssh":
		result, err := probe.ProbeSSH(ctx, address)
		if err != nil {
			return inventory.State{}, err
		}
		return inventory.State{Service: t.Kind, Version: result.Banner, Algorithms: result.Algorithms()}, nil
	case "tls":
		result, err := probe.ProbeTLS(ctx, address, probe.TLSOptions{RootCAs: p.roots, Versions: tlsVersions, Groups: tlsGroups})
		if err != nil {
			return inventory.State{}, err
		}
		algorithms := result.Algorithms()
		if len(algorithms) == 0 {
			return inventory.State{}, errors.New("no TLS handshake succeeded; check that the certificate is trusted " +
				"(SSL_CERT_FILE adds roots) and matches the host name")
		}
		return inventory.State{Service: t.Kind, Algorithms: algorithms}, nil
	}
	return inventory.State{}, fmt.Errorf("unknown target kind %q", t.Kind)
}

// sshInspector runs every crypto plugin that detects its service on a host.
type sshInspector struct {
	connect func(credentials) (transport.Connector, error)
}

func (i sshInspector) Inspect(ctx context.Context, h transport.Host, c credentials) ([]inventory.State, error) {
	conn, err := i.connect(c)
	if err != nil {
		return nil, err
	}
	// Report a host that cannot be reached once, not once per plugin.
	session, err := conn.Open(ctx, h)
	if err != nil {
		return nil, err
	}
	if err := session.Close(); err != nil {
		return nil, fmt.Errorf("close connection: %w", err)
	}
	var (
		states   []inventory.State
		failures []error
	)
	for _, p := range []plugins.Plugin{sshd.New(conn), nginx.New(conn), caddy.New(conn), wireguard.New(conn)} {
		found, err := p.Detect(ctx, h)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if !found {
			continue
		}
		state, err := p.Inspect(ctx, h)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		if p.Name() == wireguard.Name {
			state.PublicFingerprints = wireGuardFingerprints(state.PublicFingerprints)
		}
		states = append(states, state)
	}
	return states, errors.Join(failures...)
}

// wireGuardFingerprints turns the "<interface>:<public key>" entries of the
// WireGuard plugin into "SHA256:" fingerprints of the raw public key, the only
// form reports accept: a bare WireGuard key cannot be told apart from a private
// one. Anything else is left for report validation to refuse.
func wireGuardFingerprints(entries []string) []string {
	out := make([]string, 0, len(entries))
	for _, entry := range entries {
		raw, err := base64.StdEncoding.DecodeString(entry[strings.LastIndexByte(entry, ':')+1:])
		if err == nil && len(raw) == 32 {
			sum := sha256.Sum256(raw)
			entry = "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
		}
		out = append(out, entry)
	}
	return out
}

// sshConnector loads the identity and known hosts files. Errors never quote the
// identity file.
func sshConnector(c credentials) (transport.Connector, error) {
	key, err := os.ReadFile(filepath.Clean(c.IdentityFile))
	if err != nil {
		return nil, fmt.Errorf("read identity file: %w", err)
	}
	signer, err := ssh.ParsePrivateKey(key)
	var locked *ssh.PassphraseMissingError
	switch {
	case errors.As(err, &locked):
		return nil, errors.New("identity file: passphrase protected keys are not supported")
	case err != nil:
		return nil, errors.New("identity file: not a usable SSH key")
	}
	conn, err := transport.NewSSHConnector(transport.SSHConfig{
		KnownHostsFiles: []string{c.KnownHostsFile},
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
	})
	if err != nil {
		return nil, fmt.Errorf("configure SSH: %w", err)
	}
	return conn, nil
}
