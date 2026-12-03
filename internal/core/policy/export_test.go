package policy

import "testing"

// VerifierFromKeysFile exposes the parser of policies/trust/profile-stable.keys.
var VerifierFromKeysFile = verifierFromKeysFile

// SetBaseline replaces the embedded baseline envelope for one test. nil
// means "no baseline shipped".
func SetBaseline(t testing.TB, envelope []byte) {
	t.Helper()
	old := baselineSource
	baselineSource = func() ([]byte, bool) { return envelope, envelope != nil }
	t.Cleanup(func() { baselineSource = old })
}
