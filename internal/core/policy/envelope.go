package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/Kvmyk/ostoya/internal/core/signing"
)

const (
	envelopeVersion = 1
	// maxEnvelopeSize bounds the input before any parsing.
	maxEnvelopeSize = 1 << 20
)

// envelope is the signed profile file (docs/adr/0007):
//
//	{"v":1,"payload":"<base64 of the canonical profile>","signatures":[{"key_id":...,"ed25519":...,"mldsa65":...}]}
//
// The signatures cover the exact payload bytes with purpose profile-stable.
type envelope struct {
	V          int                 `json:"v"`
	Payload    []byte              `json:"payload"`
	Signatures []signing.Signature `json:"signatures"`
}

// Verified is a profile whose envelope passed the M-of-N signature check and
// whose payload passed every validity check. Only Load creates one, so
// Accept and the planner can never be handed an unverified profile.
type Verified struct {
	profile  Profile
	digest   string
	payload  []byte
	verifier *signing.Verifier
}

// Profile returns a copy of the verified profile.
func (v Verified) Profile() Profile {
	p := v.profile
	p.Metadata.Sources = slices.Clone(p.Metadata.Sources)
	p.Spec.TLS.Protocols = slices.Clone(p.Spec.TLS.Protocols)
	p.Spec.TLS.Groups = slices.Clone(p.Spec.TLS.Groups)
	p.Spec.SSH.Kex = slices.Clone(p.Spec.SSH.Kex)
	p.Spec.SSH.HostKeys = slices.Clone(p.Spec.SSH.HostKeys)
	return p
}

// Digest returns the lowercase hex SHA-256 of the signed payload.
func (v Verified) Digest() string { return v.digest }

// IsZero reports whether v was not produced by Load.
func (v Verified) IsZero() bool { return v.digest == "" || v.verifier == nil }

// Load verifies a signed profile envelope and returns the profile.
//
// Order: the verifier must be a profile-stable verifier with trusted keys
// (else ErrNoTrustedKeys); the envelope must be well formed (else
// ErrInvalid); the payload must carry valid signatures from at least M
// trusted keys (else ErrSignature); only then is the payload parsed and
// validated (else ErrInvalid). Production callers pass DefaultVerifier().
func Load(data []byte, v *signing.Verifier) (Verified, error) {
	if v == nil || v.Purpose() != signing.PurposeProfileStable {
		return Verified{}, fmt.Errorf("%w: a %s verifier is required", ErrNoTrustedKeys, signing.PurposeProfileStable)
	}
	if m, n := v.Threshold(); m < 1 || n < m {
		return Verified{}, fmt.Errorf("%w: threshold %d of %d", ErrNoTrustedKeys, m, n)
	}
	env, err := decodeEnvelope(data)
	if err != nil {
		return Verified{}, err
	}
	if err := v.Verify(env.Payload, env.Signatures); err != nil {
		return Verified{}, fmt.Errorf("%w: %w", ErrSignature, err)
	}
	p, err := parseCanonical(env.Payload)
	if err != nil {
		return Verified{}, err
	}
	sum := sha256.Sum256(env.Payload)
	return Verified{profile: p, digest: hex.EncodeToString(sum[:]), payload: bytes.Clone(env.Payload), verifier: v}, nil
}

func decodeEnvelope(data []byte) (envelope, error) {
	if len(data) > maxEnvelopeSize {
		return envelope{}, fmt.Errorf("%w: envelope larger than %d bytes", ErrInvalid, maxEnvelopeSize)
	}
	var env envelope
	if err := decodeExact(data, &env); err != nil {
		return envelope{}, fmt.Errorf("%w: envelope: %w", ErrInvalid, err)
	}
	if env.V != envelopeVersion {
		return envelope{}, fmt.Errorf("%w: envelope version %d, want %d", ErrInvalid, env.V, envelopeVersion)
	}
	if len(env.Payload) == 0 || len(env.Payload) > maxPayloadSize {
		return envelope{}, fmt.Errorf("%w: payload size %d outside 1..%d", ErrInvalid, len(env.Payload), maxPayloadSize)
	}
	return env, nil
}

// NewEnvelope canonicalizes and validates a profile document and returns an
// envelope signed by key. It refuses profiles that Load would reject.
func NewEnvelope(doc []byte, key *signing.PrivateKey) ([]byte, error) {
	payload, err := Canonicalize(doc)
	if err != nil {
		return nil, err
	}
	sig, err := key.Sign(signing.PurposeProfileStable, payload)
	if err != nil {
		return nil, fmt.Errorf("policy: sign profile: %w", err)
	}
	return encodeEnvelope(envelope{V: envelopeVersion, Payload: payload, Signatures: []signing.Signature{sig}})
}

// AddSignature adds key's signature to an existing envelope (for M-of-N
// signing). doc must canonicalize to the envelope's payload, so a signer
// always signs the document they reviewed.
func AddSignature(data, doc []byte, key *signing.PrivateKey) ([]byte, error) {
	env, err := decodeEnvelope(data)
	if err != nil {
		return nil, err
	}
	payload, err := Canonicalize(doc)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(payload, env.Payload) {
		return nil, fmt.Errorf("%w: the envelope signs a different profile", ErrInvalid)
	}
	id := key.Public().ID()
	for _, s := range env.Signatures {
		if s.KeyID == id {
			return nil, fmt.Errorf("%w: key %s already signed this envelope", ErrInvalid, id)
		}
	}
	sig, err := key.Sign(signing.PurposeProfileStable, payload)
	if err != nil {
		return nil, fmt.Errorf("policy: sign profile: %w", err)
	}
	env.Signatures = append(env.Signatures, sig)
	return encodeEnvelope(env)
}

func encodeEnvelope(env envelope) ([]byte, error) {
	out, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("policy: encode envelope: %w", err)
	}
	return append(out, '\n'), nil
}
