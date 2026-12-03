// Package policies embeds the policy data files shipped with ostoya.
package policies

import (
	"embed"
	"errors"
	"io/fs"
)

//go:embed crypto-levels.json
var cryptoLevels string

//go:embed trust/profile-stable.keys
var profileStableKeys string

// profiles holds signed profile envelopes. Only profiles/baseline.profile.json
// is read; it may be absent until maintainers sign a baseline.
//
//go:embed profiles
var profiles embed.FS

// baselinePath is the embedded baseline profile envelope (docs/adr/0007).
const baselinePath = "profiles/baseline.profile.json"

// CryptoLevels returns the table that assigns a level to each algorithm.
func CryptoLevels() []byte { return []byte(cryptoLevels) }

// ProfileStableKeys returns the maintainer public keys trusted to sign crypto
// profiles: one "ostoya-hybrid-v1:" key per line, '#' comments allowed.
func ProfileStableKeys() []byte { return []byte(profileStableKeys) }

// BaselineProfile returns the embedded baseline profile envelope and true, or
// nil and false if this build ships no baseline. The envelope is unverified:
// callers must verify it like any other profile.
func BaselineProfile() ([]byte, bool) {
	b, err := profiles.ReadFile(baselinePath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, false
	}
	if err != nil {
		// Any other error means a broken build. Report the baseline as present
		// but empty, so verification fails instead of running without a floor.
		return []byte{}, true
	}
	return b, true
}
