package policy

import (
	"bufio"
	"bytes"
	"fmt"
	"strings"

	"github.com/Kvmyk/ostoya/internal/core/signing"
	"github.com/Kvmyk/ostoya/policies"
)

// Threshold is M: the number of distinct trusted maintainer signatures a
// profile needs (SPEC section 7: 1 of 1 at the start, 2 of 3 later). It is a
// constant and changes only with a release, like the trusted keys.
const Threshold = 1

// DefaultVerifier returns the verifier for profiles: purpose profile-stable,
// the maintainer keys embedded from policies/trust/profile-stable.keys and M
// = Threshold. There is deliberately no way to add keys or lower M through a
// flag, environment variable, configuration file or signed content. It
// returns ErrNoTrustedKeys while the embedded file lists no key.
func DefaultVerifier() (*signing.Verifier, error) {
	return verifierFromKeysFile(policies.ProfileStableKeys())
}

// verifierFromKeysFile parses one "ostoya-hybrid-v1:" public key per line
// ('#' comments and blank lines allowed) and builds the profile verifier.
func verifierFromKeysFile(data []byte) (*signing.Verifier, error) {
	var keys []signing.PublicKey
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), 64<<10)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var k signing.PublicKey
		if err := k.UnmarshalText([]byte(line)); err != nil {
			return nil, fmt.Errorf("%w: trusted keys line %d: %w", ErrInvalid, n, err)
		}
		if seen[k.ID()] {
			return nil, fmt.Errorf("%w: trusted keys line %d: duplicate key %s", ErrInvalid, n, k.ID())
		}
		seen[k.ID()] = true
		keys = append(keys, k)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%w: trusted keys: %w", ErrInvalid, err)
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("%w: policies/trust/profile-stable.keys lists no maintainer key", ErrNoTrustedKeys)
	}
	if len(keys) < Threshold {
		return nil, fmt.Errorf("%w: %d trusted keys for a threshold of %d", ErrInvalid, len(keys), Threshold)
	}
	v, err := signing.NewVerifier(signing.PurposeProfileStable, Threshold, keys)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return v, nil
}
