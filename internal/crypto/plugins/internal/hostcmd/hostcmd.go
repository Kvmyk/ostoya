// Package hostcmd holds helpers shared by the crypto plugins for running
// fixed, read-only inspection commands on a host.
package hostcmd

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/Kvmyk/ostoya/internal/core/transport"
	"github.com/Kvmyk/ostoya/internal/crypto/plugins"
)

var (
	// ErrNotFound reports that none of the candidate programs exist.
	ErrNotFound = errors.New("program not found")
	// ErrSecretInOutput reports command output that contains private key
	// material. The output is discarded and never parsed, logged or stored.
	ErrSecretInOutput = errors.New("command output contains private key material; output discarded")
)

// algorithmName is the accepted form of an algorithm, group or protocol name
// taken from host output. It excludes ':' (the inventory category separator),
// whitespace and anything that does not look like a registered name.
var algorithmName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.@+_-]{0,99}$`)

// ValidName reports whether s can be stored as an algorithm name.
func ValidName(s string) bool { return algorithmName.MatchString(s) }

// Try runs c and rejects output that contains private key material. A
// non-zero exit code is returned in the result, not as an error.
func Try(ctx context.Context, e transport.Executor, c transport.Command) (transport.Result, error) {
	res, err := e.Run(ctx, c)
	if err != nil {
		return transport.Result{}, err
	}
	if containsSecret(res.Stdout) || containsSecret(res.Stderr) {
		return transport.Result{}, fmt.Errorf("%s: %w", c, ErrSecretInOutput)
	}
	return res, nil
}

func containsSecret(b []byte) bool {
	return bytes.Contains(b, []byte("PRIVATE KEY-----")) || bytes.Contains(b, []byte("PuTTY-User-Key-File"))
}

// Find runs args with each candidate program until one exists and returns
// its path and result. The result may have a non-zero exit code.
func Find(ctx context.Context, e transport.Executor, candidates []string, args ...string) (string, transport.Result, error) {
	for _, p := range candidates {
		res, err := Try(ctx, e, transport.Command{Path: p, Args: args})
		if err != nil {
			return "", transport.Result{}, err
		}
		if res.ExitCode != transport.ExitNotFound {
			return p, res, nil
		}
	}
	return "", transport.Result{}, fmt.Errorf("%w: %s", ErrNotFound, strings.Join(candidates, ", "))
}

// Run runs c and fails on a non-zero exit code. Errors name the command and
// exit code but never include its output, which may contain host data.
func Run(ctx context.Context, e transport.Executor, c transport.Command) (transport.Result, error) {
	res, err := Try(ctx, e, c)
	if err != nil {
		return transport.Result{}, err
	}
	if res.ExitCode != 0 {
		return transport.Result{}, fmt.Errorf("%s: exit status %d", c, res.ExitCode)
	}
	return res, nil
}

// Lines splits output into trimmed, non-empty lines.
func Lines(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64*1024), transport.MaxOutput)
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// Prefixed returns "category:name" for each name, dropping duplicates and
// names that fail ValidName, in input order (inventory.State convention, docs/adr/0005).
func Prefixed(category string, names []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, n := range names {
		if !ValidName(n) || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, category+":"+n)
	}
	return out
}

// NotImplemented wraps plugins.ErrNotImplemented with the plugin and
// operation name.
func NotImplemented(plugin, op string) error {
	return fmt.Errorf("%s: %s: %w", plugin, op, plugins.ErrNotImplemented)
}

// Output returns stdout followed by stderr in a new slice. Version banners
// are printed on either stream depending on the program.
func Output(r transport.Result) []byte {
	out := make([]byte, 0, len(r.Stdout)+len(r.Stderr))
	out = append(out, r.Stdout...)
	return append(out, r.Stderr...)
}
