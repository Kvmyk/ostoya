package signing

import (
	"errors"
	"testing"
)

func keys(t *testing.T, n int) ([]*PrivateKey, []PublicKey) {
	t.Helper()
	priv := make([]*PrivateKey, n)
	pub := make([]PublicKey, n)
	for i := range n {
		priv[i] = mustKey(t)
		pub[i] = priv[i].Public()
	}
	return priv, pub
}

func TestVerifierOneOfOne(t *testing.T) {
	priv, pub := keys(t, 1)
	v, err := NewVerifier(PurposeProfileStable, 1, pub)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	payload := []byte("profile")
	sig := mustSign(t, priv[0], PurposeProfileStable, payload)
	if err := v.Verify(payload, []Signature{sig}); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if m, n := v.Threshold(); m != 1 || n != 1 {
		t.Fatalf("Threshold() = %d of %d", m, n)
	}
	if v.Purpose() != PurposeProfileStable {
		t.Fatalf("Purpose() = %q", v.Purpose())
	}
}

// Invariant 5: missing signature means rejection, never a warning.
func TestVerifierRejectsUnsigned(t *testing.T) {
	_, pub := keys(t, 1)
	v, err := NewVerifier(PurposeProfileStable, 1, pub)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	for name, sigs := range map[string][]Signature{
		"nil":   nil,
		"empty": {},
		"blank": {{}},
	} {
		if err := v.Verify([]byte("x"), sigs); !errors.Is(err, ErrUnsigned) {
			t.Fatalf("%s: got %v, want ErrUnsigned", name, err)
		}
	}
}

func TestVerifierRejectsUntrustedSigner(t *testing.T) {
	_, pub := keys(t, 1)
	stranger := mustKey(t)
	v, err := NewVerifier(PurposeProfileStable, 1, pub)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	payload := []byte("profile")
	sig := mustSign(t, stranger, PurposeProfileStable, payload)
	if err := v.Verify(payload, []Signature{sig}); !errors.Is(err, ErrThreshold) {
		t.Fatalf("untrusted signer: got %v, want ErrThreshold", err)
	}
}

// A signature that claims a trusted key but does not verify is tampering and
// fails the whole check, even if enough other signatures are valid.
func TestVerifierRejectsBadSignatureFromTrustedKey(t *testing.T) {
	priv, pub := keys(t, 3)
	v, err := NewVerifier(PurposeContentStable, 2, pub)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	payload := []byte("pack")
	s0 := mustSign(t, priv[0], PurposeContentStable, payload)
	s1 := mustSign(t, priv[1], PurposeContentStable, payload)
	s2 := mustSign(t, priv[2], PurposeContentStable, payload)
	s2.MLDSA65[0] ^= 0xff
	if err := v.Verify(payload, []Signature{s0, s1, s2}); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v, want ErrBadSignature", err)
	}
}

func TestVerifierThresholdTwoOfThree(t *testing.T) {
	priv, pub := keys(t, 3)
	v, err := NewVerifier(PurposeContentStable, 2, pub)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	payload := []byte("pack")
	s0 := mustSign(t, priv[0], PurposeContentStable, payload)
	s0again := mustSign(t, priv[0], PurposeContentStable, payload)
	s2 := mustSign(t, priv[2], PurposeContentStable, payload)
	stranger := mustSign(t, mustKey(t), PurposeContentStable, payload)

	if err := v.Verify(payload, []Signature{s0}); !errors.Is(err, ErrThreshold) {
		t.Fatalf("1 of 2: got %v, want ErrThreshold", err)
	}
	if err := v.Verify(payload, []Signature{s0, s0}); !errors.Is(err, ErrThreshold) {
		t.Fatalf("same signature twice counted twice: %v", err)
	}
	if err := v.Verify(payload, []Signature{s0, s0again}); !errors.Is(err, ErrThreshold) {
		t.Fatalf("same signer twice counted twice: %v", err)
	}
	if err := v.Verify(payload, []Signature{s0, stranger}); !errors.Is(err, ErrThreshold) {
		t.Fatalf("untrusted signer counted: %v", err)
	}
	if err := v.Verify(payload, []Signature{s0, s2}); err != nil {
		t.Fatalf("2 of 3: %v", err)
	}
	if err := v.Verify(payload, []Signature{stranger, s2, s0}); err != nil {
		t.Fatalf("2 of 3 with extra untrusted signer: %v", err)
	}
}

// Separate trust roots: a fast-channel CI key never verifies stable content,
// neither through the purpose nor through the trusted key set.
func TestVerifierSeparatesFastAndStable(t *testing.T) {
	maintainers, maintainerPub := keys(t, 1)
	ci, ciPub := keys(t, 1)
	stable, err := NewVerifier(PurposeContentStable, 1, maintainerPub)
	if err != nil {
		t.Fatalf("NewVerifier stable: %v", err)
	}
	fast, err := NewVerifier(PurposeContentFast, 1, ciPub)
	if err != nil {
		t.Fatalf("NewVerifier fast: %v", err)
	}
	payload := []byte("rules")

	ciFast := mustSign(t, ci[0], PurposeContentFast, payload)
	ciStable := mustSign(t, ci[0], PurposeContentStable, payload)
	if err := fast.Verify(payload, []Signature{ciFast}); err != nil {
		t.Fatalf("fast channel: %v", err)
	}
	if err := stable.Verify(payload, []Signature{ciFast}); err == nil {
		t.Fatal("CI fast signature accepted as stable")
	}
	if err := stable.Verify(payload, []Signature{ciStable}); err == nil {
		t.Fatal("CI key accepted for stable purpose")
	}

	mFast := mustSign(t, maintainers[0], PurposeContentFast, payload)
	if err := stable.Verify(payload, []Signature{mFast}); err == nil {
		t.Fatal("fast-purpose signature accepted by stable verifier")
	}
}

func TestNewVerifierRejectsBadConfig(t *testing.T) {
	_, pub := keys(t, 2)
	cases := map[string]struct {
		purpose string
		m       int
		trusted []PublicKey
	}{
		"m zero":         {PurposeAudit, 0, pub},
		"m negative":     {PurposeAudit, -1, pub},
		"m above n":      {PurposeAudit, 3, pub},
		"no keys":        {PurposeAudit, 1, nil},
		"zero key":       {PurposeAudit, 1, []PublicKey{{}}},
		"duplicate key":  {PurposeAudit, 1, []PublicKey{pub[0], pub[0]}},
		"bad purpose":    {"Stable!", 1, pub},
		"empty purpose":  {"", 1, pub},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := NewVerifier(c.purpose, c.m, c.trusted); err == nil {
				t.Fatal("bad verifier config accepted")
			}
		})
	}
}

// The verifier keeps its own copy of the trusted keys, so a caller cannot
// change the trust set after construction by mutating its slice.
func TestVerifierCopiesTrustedKeys(t *testing.T) {
	_, pub := keys(t, 1)
	attacker := mustKey(t)
	v, err := NewVerifier(PurposeAudit, 1, pub)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	pub[0] = attacker.Public()
	sig := mustSign(t, attacker, PurposeAudit, []byte("x"))
	if err := v.Verify([]byte("x"), []Signature{sig}); err == nil {
		t.Fatal("trust set changed after construction")
	}
}

func TestNilVerifierRejects(t *testing.T) {
	var v *Verifier
	if err := v.Verify([]byte("x"), nil); err == nil {
		t.Fatal("nil verifier accepted")
	}
}
