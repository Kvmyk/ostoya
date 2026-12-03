package policy_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/Kvmyk/ostoya/internal/core/policy"
	"github.com/Kvmyk/ostoya/internal/core/signing"
)

// Invariant 5: a profile is valid only with a correct signature. Missing or
// invalid signatures are rejections (errors.Is ErrSignature), never warnings.

func TestLoadAcceptsValidSignature(t *testing.T) {
	m := newMaintainer(t)
	payload := canonical(t, baseProfile())
	got, err := policy.Load(signedRaw(t, payload, m.key), m.v)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.Profile(), baseProfile()) {
		t.Errorf("profile = %+v", got.Profile())
	}
	if got.Digest() != digest(payload) {
		t.Errorf("digest = %s, want sha256 of payload", got.Digest())
	}
	if got.IsZero() {
		t.Error("loaded profile reports zero")
	}
}

func TestLoadRejectsBadSignatures(t *testing.T) {
	m := newMaintainer(t)
	other := newKey(t)
	payload := canonical(t, baseProfile())
	good := sign(t, signing.PurposeProfileStable, payload, m.key)

	flipped := bytes.Replace(payload, []byte(`"version":3`), []byte(`"version":4`), 1)
	if bytes.Equal(flipped, payload) {
		t.Fatal("tamper did not change payload")
	}
	truncated := good
	truncated.MLDSA65 = good.MLDSA65[:len(good.MLDSA65)-1]
	edOnly := good
	edOnly.MLDSA65 = nil
	corrupt := good
	corrupt.Ed25519 = bytes.Clone(good.Ed25519)
	corrupt.Ed25519[0] ^= 1

	cases := map[string]struct {
		envelope []byte
		sentinel error
	}{
		"empty signature list":  {rawEnvelope(t, payload), signing.ErrUnsigned},
		"blank signature":       {rawEnvelope(t, payload, signing.Signature{}), signing.ErrUnsigned},
		"tampered payload":      {rawEnvelope(t, flipped, good), signing.ErrBadSignature},
		"wrong purpose":         {rawEnvelope(t, payload, sign(t, signing.PurposeContentStable, payload, m.key)), signing.ErrBadSignature},
		"fast channel purpose":  {rawEnvelope(t, payload, sign(t, signing.PurposeContentFast, payload, m.key)), signing.ErrBadSignature},
		"untrusted key only":    {rawEnvelope(t, payload, sign(t, signing.PurposeProfileStable, payload, other)), signing.ErrThreshold},
		"truncated ML-DSA part": {rawEnvelope(t, payload, truncated), signing.ErrBadSignature},
		"Ed25519 part only":     {rawEnvelope(t, payload, edOnly), signing.ErrBadSignature},
		"corrupt Ed25519 part":  {rawEnvelope(t, payload, corrupt), signing.ErrBadSignature},
		"bad trusted next to valid": {
			rawEnvelope(t, payload, good, corrupt), signing.ErrBadSignature,
		},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := policy.Load(c.envelope, m.v)
			if !errors.Is(err, policy.ErrSignature) {
				t.Fatalf("err = %v, want ErrSignature", err)
			}
			if !errors.Is(err, c.sentinel) {
				t.Errorf("err = %v, want also %v", err, c.sentinel)
			}
			if !got.IsZero() {
				t.Error("rejected profile returned a value")
			}
		})
	}
}

func TestLoadRejectsMissingSignatureField(t *testing.T) {
	m := newMaintainer(t)
	payload := canonical(t, baseProfile())
	env, err := json.Marshal(map[string]any{"v": 1, "payload": payload})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Load(env, m.v); !errors.Is(err, policy.ErrSignature) {
		t.Fatalf("err = %v, want ErrSignature", err)
	}
}

func TestLoadEnforcesThreshold(t *testing.T) {
	a, b, c := newKey(t), newKey(t), newKey(t)
	v := verifierFor(t, 2, a, b, c)
	payload := canonical(t, baseProfile())

	if _, err := policy.Load(signedRaw(t, payload, a), v); !errors.Is(err, policy.ErrSignature) || !errors.Is(err, signing.ErrThreshold) {
		t.Fatalf("1 of 3 with M=2: err = %v, want ErrSignature and ErrThreshold", err)
	}
	if _, err := policy.Load(signedRaw(t, payload, a, a), v); !errors.Is(err, signing.ErrThreshold) {
		t.Fatalf("same key twice: err = %v, want ErrThreshold", err)
	}
	if _, err := policy.Load(signedRaw(t, payload, a, c), v); err != nil {
		t.Fatalf("2 of 3: %v", err)
	}
}

func TestLoadRequiresProfileVerifier(t *testing.T) {
	k := newKey(t)
	env := signedProfile(t, baseProfile(), k)
	if _, err := policy.Load(env, nil); !errors.Is(err, policy.ErrNoTrustedKeys) {
		t.Fatalf("nil verifier: err = %v, want ErrNoTrustedKeys", err)
	}
	content, err := signing.NewVerifier(signing.PurposeContentStable, 1, []signing.PublicKey{k.Public()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Load(env, content); !errors.Is(err, policy.ErrNoTrustedKeys) {
		t.Fatalf("content verifier: err = %v, want ErrNoTrustedKeys", err)
	}
}

// Verify happens before parsing: an envelope with an unsigned payload that
// is not even JSON is reported as a signature failure, not a parse error.
func TestLoadVerifiesBeforeParsing(t *testing.T) {
	m := newMaintainer(t)
	_, err := policy.Load(rawEnvelope(t, []byte("not json")), m.v)
	if !errors.Is(err, policy.ErrSignature) || errors.Is(err, policy.ErrInvalid) {
		t.Fatalf("err = %v, want ErrSignature only", err)
	}
}

func TestLoadRejectsMalformedEnvelope(t *testing.T) {
	m := newMaintainer(t)
	payload := canonical(t, baseProfile())
	good := signedRaw(t, payload, m.key)
	cases := map[string][]byte{
		"not json":       []byte("{"),
		"unknown field":  bytes.Replace(good, []byte(`{"v":1,`), []byte(`{"v":1,"x":1,`), 1),
		"trailing data":  append(bytes.Clone(good), []byte(` {}`)...),
		"wrong version":  bytes.Replace(good, []byte(`{"v":1,`), []byte(`{"v":2,`), 1),
		"duplicate key":  bytes.Replace(good, []byte(`{"v":1,`), []byte(`{"v":1,"v":1,`), 1),
		"case variant":   bytes.Replace(good, []byte(`"payload"`), []byte(`"Payload"`), 1),
		"empty payload":  rawEnvelope(t, nil, sign(t, signing.PurposeProfileStable, nil, m.key)),
		"too large":      append(bytes.Clone(good), bytes.Repeat([]byte(" "), 2<<20)...),
		"not an object":  []byte(`[]`),
		"payload number": []byte(`{"v":1,"payload":1,"signatures":[]}`),
	}
	for name, env := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := policy.Load(env, m.v)
			if err == nil {
				t.Fatal("accepted")
			}
			if !errors.Is(err, policy.ErrInvalid) && !errors.Is(err, policy.ErrSignature) {
				t.Fatalf("err = %v, want ErrInvalid or ErrSignature", err)
			}
		})
	}
}

func TestErrorsDoNotLeakSignatures(t *testing.T) {
	m := newMaintainer(t)
	payload := canonical(t, baseProfile())
	s := sign(t, signing.PurposeProfileStable, payload, m.key)
	s.Ed25519[1] ^= 1
	_, err := policy.Load(rawEnvelope(t, payload, s), m.v)
	if err == nil {
		t.Fatal("accepted")
	}
	b, _ := json.Marshal(s)
	var enc struct {
		Ed string `json:"ed25519"`
		ML string `json:"mldsa65"`
	}
	_ = json.Unmarshal(b, &enc)
	if strings.Contains(err.Error(), enc.Ed[:16]) || strings.Contains(err.Error(), enc.ML[:16]) {
		t.Errorf("error contains signature bytes: %v", err)
	}
}

func TestNewEnvelopeRoundTrip(t *testing.T) {
	a, b := newKey(t), newKey(t)
	src, err := json.MarshalIndent(baseProfile(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	env, err := policy.NewEnvelope(src, a)
	if err != nil {
		t.Fatal(err)
	}
	two := verifierFor(t, 2, a, b)
	if _, err := policy.Load(env, two); !errors.Is(err, signing.ErrThreshold) {
		t.Fatalf("one signature for M=2: %v", err)
	}
	env, err = policy.AddSignature(env, src, b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := policy.Load(env, two)
	if err != nil {
		t.Fatal(err)
	}
	if got.Digest() != digest(canonical(t, baseProfile())) {
		t.Error("payload is not the canonical encoding")
	}
	if _, err := policy.AddSignature(env, src, b); err == nil {
		t.Error("second signature from the same key accepted")
	}
	changed, _ := json.Marshal(with(func(p *policy.Profile) { p.Metadata.Version = 9 }))
	if _, err := policy.AddSignature(env, changed, newKey(t)); !errors.Is(err, policy.ErrInvalid) {
		t.Errorf("signature for different profile: err = %v, want ErrInvalid", err)
	}
}

// Maintainers can sign only valid profiles.
func TestNewEnvelopeRefusesInvalidProfile(t *testing.T) {
	bad := canonical(t, with(func(p *policy.Profile) { p.Spec.SSH.Kex = []string{"diffie-hellman-group14-sha256"} }))
	if _, err := policy.NewEnvelope(bad, newKey(t)); !errors.Is(err, policy.ErrInvalid) {
		t.Fatalf("err = %v, want ErrInvalid", err)
	}
}

func TestZeroVerifiedIsZero(t *testing.T) {
	var v policy.Verified
	if !v.IsZero() || v.Digest() != "" {
		t.Error("zero Verified is not zero")
	}
}
