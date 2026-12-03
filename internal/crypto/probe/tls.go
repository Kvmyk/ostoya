package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
)

type TLSOptions struct {
	ServerName string
	RootCAs    *x509.CertPool

	Versions []uint16
	Groups   []tls.CurveID
}

type TrialOutcome string

const (
	Accepted     TrialOutcome = "accepted"
	Rejected     TrialOutcome = "rejected"
	Inconclusive TrialOutcome = "inconclusive"
)

type TLSTrial struct {
	RequestedVersion, Version           uint16
	RequestedGroup, Group               tls.CurveID
	Outcome                             TrialOutcome
	Cipher, KeyType, SignatureAlgorithm string
	KeyBits                             int
	Reason                              string
}
type TLSResult struct{ Trials []TLSTrial }

func ProbeTLS(ctx context.Context, address string, opts TLSOptions) (TLSResult, error) {
	var result TLSResult
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return result, fmt.Errorf("parse TLS endpoint: %w", err)
	}
	if opts.ServerName == "" {
		opts.ServerName = host
	}
	if len(opts.Versions) == 0 {
		return result, errors.New("missing candidate TLS versions")
	}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	for _, v := range opts.Versions {
		if v < tls.VersionTLS10 || v > tls.VersionTLS13 {
			return result, fmt.Errorf("unknown TLS version %d", v)
		}
		groups := append([]tls.CurveID{0}, opts.Groups...)
		for i, g := range groups {
			if i > 0 && (g == 0 || (v < tls.VersionTLS13 && hybridGroup(g))) {
				continue
			}
			trial := tlsTrial(ctx, address, opts, v, g)
			result.Trials = append(result.Trials, trial)
			if err := ctx.Err(); err != nil {
				return result, fmt.Errorf("TLS probe stopped: %w", err)
			}
		}
	}
	return result, nil
}

func hybridGroup(g tls.CurveID) bool {
	return g == tls.X25519MLKEM768 || g == tls.SecP256r1MLKEM768 || g == tls.SecP384r1MLKEM1024
}

func tlsTrial(ctx context.Context, address string, opts TLSOptions, v uint16, g tls.CurveID) TLSTrial {
	trial := TLSTrial{RequestedVersion: v, RequestedGroup: g, Outcome: Inconclusive}
	cfg := &tls.Config{ServerName: opts.ServerName, RootCAs: opts.RootCAs, MinVersion: v, MaxVersion: v}
	if g != 0 {
		cfg.CurvePreferences = []tls.CurveID{g}
	}

	d := tls.Dialer{Config: cfg}
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		trial.Reason = "handshake inconclusive"
		// TCP TLS exposes remote alerts through net.OpError. A generic handshake
		// failure can also indicate a cipher mismatch or client authentication.
		var op *net.OpError
		if errors.As(err, &op) && op.Op == "remote error" && op.Err.Error() == "tls: protocol version not supported" {
			trial.Outcome = Rejected
			trial.Reason = "peer rejected protocol version"
		}
		if errors.As(err, &op) && op.Op == "remote error" && op.Err.Error() == "tls: handshake failure" {
			trial.Reason = "peer rejected offered handshake"
		}
		return trial
	}
	defer func() { _ = conn.Close() }()
	tc, ok := conn.(*tls.Conn)
	if !ok {
		trial.Reason = "missing TLS connection state"
		return trial
	}
	cs := tc.ConnectionState()
	trial.Version = cs.Version
	trial.Group = cs.CurveID
	trial.Cipher = tls.CipherSuiteName(cs.CipherSuite)
	if v != cs.Version || (g != 0 && g != cs.CurveID) {
		trial.Reason = "negotiated parameters differ from trial"
		return trial
	}
	if len(cs.PeerCertificates) == 0 {
		trial.Reason = "missing leaf certificate"
		return trial
	}
	leaf := cs.PeerCertificates[0]
	trial.KeyType, trial.KeyBits = publicKey(leaf.PublicKey)
	trial.SignatureAlgorithm = leaf.SignatureAlgorithm.String()
	trial.Outcome = Accepted
	return trial
}

func publicKey(pub any) (string, int) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return "rsa", k.N.BitLen()
	case *ecdsa.PublicKey:
		return "ecdsa", k.Params().BitSize
	case ed25519.PublicKey:
		return "ed25519", len(k) * 8
	default:
		return "unknown", 0
	}
}

func (r TLSResult) Algorithms() []string {
	var result []string
	for _, t := range r.Trials {
		if t.Outcome != Accepted {
			continue
		}
		result = append(result, "tls-proto:"+strings.Replace(tls.VersionName(t.Version), "TLS ", "TLSv", 1))
		if t.Group != 0 && t.RequestedGroup == t.Group {
			group := strings.TrimPrefix(t.Group.String(), "Curve")
			if group == "P256" || group == "P384" || group == "P521" {
				group = "P-" + group[1:]
			}
			result = append(result, "tls-group:"+group)
		}
		if t.Cipher != "" {
			result = append(result, "tls-cipher:"+t.Cipher)
		}
		if t.KeyType != "" {
			key := "cert-key:" + t.KeyType
			if t.KeyBits > 0 {
				key += ":" + strconv.Itoa(t.KeyBits)
			}
			result = append(result, key)
		}
	}
	slices.Sort(result)
	return slices.Compact(result)
}
