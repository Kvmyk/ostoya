package policy_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/signing"
)

// baseProfile is the SPEC section 7 example with level-table names.
func baseProfile() policy.Profile {
	return policy.Profile{
		APIVersion: "ostoya.dev/v1",
		Kind:       "CryptoProfile",
		Metadata: policy.Metadata{
			Name:    "baseline-2026",
			Version: 3,
			Issued:  "2026-12-10",
			Sources: []string{"https://www.openssh.org/pq.html"},
		},
		Spec: policy.Settings{
			MinimumLevel: 2,
			TLS: policy.TLS{
				Protocols: []string{"TLSv1.3"},
				Groups:    []string{"X25519MLKEM768", "X25519"},
			},
			SSH: policy.SSH{
				Kex:      []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512@openssh.com", "curve25519-sha256"},
				HostKeys: []string{"ssh-ed25519"},
			},
			WireGuard:    policy.WireGuard{RequirePSK: true, PSKRotationDays: 30},
			Certificates: policy.Certificates{KeyType: "ecdsa", KeyBits: 384, MaxLifetimeDays: 90},
		},
	}
}

// with returns a copy of baseProfile changed by f. Slices are fresh per call.
func with(f func(p *policy.Profile)) policy.Profile {
	p := baseProfile()
	f(&p)
	return p
}

func canonical(t testing.TB, p policy.Profile) []byte {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func newKey(t testing.TB) *signing.PrivateKey {
	t.Helper()
	k, err := signing.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func sign(t testing.TB, purpose string, payload []byte, k *signing.PrivateKey) signing.Signature {
	t.Helper()
	s, err := k.Sign(purpose, payload)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// wireEnvelope pins the envelope wire format of docs/adr/0007.
type wireEnvelope struct {
	V          int                 `json:"v"`
	Payload    []byte              `json:"payload"`
	Signatures []signing.Signature `json:"signatures"`
}

func rawEnvelope(t testing.TB, payload []byte, sigs ...signing.Signature) []byte {
	t.Helper()
	if sigs == nil {
		sigs = []signing.Signature{}
	}
	b, err := json.Marshal(wireEnvelope{V: 1, Payload: payload, Signatures: sigs})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// signedRaw signs arbitrary payload bytes with profile-stable, bypassing all
// profile validation, so tests can check that Load validates after verifying.
func signedRaw(t testing.TB, payload []byte, keys ...*signing.PrivateKey) []byte {
	t.Helper()
	var sigs []signing.Signature
	for _, k := range keys {
		sigs = append(sigs, sign(t, signing.PurposeProfileStable, payload, k))
	}
	return rawEnvelope(t, payload, sigs...)
}

func signedProfile(t testing.TB, p policy.Profile, keys ...*signing.PrivateKey) []byte {
	t.Helper()
	return signedRaw(t, canonical(t, p), keys...)
}

func verifierFor(t testing.TB, m int, keys ...*signing.PrivateKey) *signing.Verifier {
	t.Helper()
	pubs := make([]signing.PublicKey, 0, len(keys))
	for _, k := range keys {
		pubs = append(pubs, k.Public())
	}
	v, err := signing.NewVerifier(signing.PurposeProfileStable, m, pubs)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// maintainer bundles a test maintainer key and a 1-of-1 verifier for it.
type maintainer struct {
	key *signing.PrivateKey
	v   *signing.Verifier
}

func newMaintainer(t testing.TB) maintainer {
	t.Helper()
	k := newKey(t)
	return maintainer{key: k, v: verifierFor(t, 1, k)}
}

// load signs p and loads it, failing the test on error.
func (m maintainer) load(t testing.TB, p policy.Profile) policy.Verified {
	t.Helper()
	v, err := policy.Load(signedProfile(t, p, m.key), m.v)
	if err != nil {
		t.Fatalf("load %s v%d: %v", p.Metadata.Name, p.Metadata.Version, err)
	}
	return v
}
