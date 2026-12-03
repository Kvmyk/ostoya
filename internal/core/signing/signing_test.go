package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"strings"
	"testing"
)

// mustKey generates a fresh hybrid key or fails the test.
func mustKey(t *testing.T) *PrivateKey {
	t.Helper()
	k, err := GenerateKey()
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	return k
}

func mustSign(t *testing.T, k *PrivateKey, purpose string, payload []byte) Signature {
	t.Helper()
	sig, err := k.Sign(purpose, payload)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	return sig
}

func cloneSig(s Signature) Signature {
	return Signature{
		KeyID:   s.KeyID,
		Ed25519: bytes.Clone(s.Ed25519),
		MLDSA65: bytes.Clone(s.MLDSA65),
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	k := mustKey(t)
	payload := []byte("profile body")
	sig := mustSign(t, k, PurposeProfileStable, payload)

	if sig.KeyID != k.Public().ID() {
		t.Fatalf("signature key id %q, want %q", sig.KeyID, k.Public().ID())
	}
	if len(sig.Ed25519) != ed25519.SignatureSize {
		t.Fatalf("ed25519 signature size %d", len(sig.Ed25519))
	}
	if len(sig.MLDSA65) != mldsa.MLDSA65SignatureSize {
		t.Fatalf("ml-dsa-65 signature size %d", len(sig.MLDSA65))
	}
	if err := k.Public().Verify(PurposeProfileStable, payload, sig); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

// Invariant 5: a signature is valid only if BOTH algorithms verify.
func TestVerifyRejectsBrokenHybridParts(t *testing.T) {
	k := mustKey(t)
	other := mustKey(t)
	payload := []byte("payload")
	good := mustSign(t, k, PurposeContentStable, payload)
	otherSig := mustSign(t, other, PurposeContentStable, payload)

	cases := map[string]func(s *Signature){
		"missing ed25519":   func(s *Signature) { s.Ed25519 = nil },
		"missing ml-dsa":    func(s *Signature) { s.MLDSA65 = nil },
		"missing both":      func(s *Signature) { s.Ed25519, s.MLDSA65 = nil, nil },
		"flipped ed25519":   func(s *Signature) { s.Ed25519[3] ^= 0x01 },
		"flipped ml-dsa":    func(s *Signature) { s.MLDSA65[100] ^= 0x01 },
		"short ed25519":     func(s *Signature) { s.Ed25519 = s.Ed25519[:ed25519.SignatureSize-1] },
		"long ml-dsa":       func(s *Signature) { s.MLDSA65 = append(s.MLDSA65, 0) },
		"ed25519 from other key": func(s *Signature) {
			s.Ed25519 = bytes.Clone(otherSig.Ed25519)
		},
		"ml-dsa from other key": func(s *Signature) {
			s.MLDSA65 = bytes.Clone(otherSig.MLDSA65)
		},
		"wrong key id": func(s *Signature) { s.KeyID = other.Public().ID() },
		"empty key id": func(s *Signature) { s.KeyID = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			s := cloneSig(good)
			mutate(&s)
			err := k.Public().Verify(PurposeContentStable, payload, s)
			if err == nil {
				t.Fatal("tampered signature accepted")
			}
			if !errors.Is(err, ErrBadSignature) && !errors.Is(err, ErrUnsigned) {
				t.Fatalf("unexpected error kind: %v", err)
			}
		})
	}
}

func TestVerifyRejectsModifiedPayload(t *testing.T) {
	k := mustKey(t)
	sig := mustSign(t, k, PurposeAudit, []byte("original"))
	if err := k.Public().Verify(PurposeAudit, []byte("originaL"), sig); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("modified payload: got %v, want ErrBadSignature", err)
	}
}

// Domain separation: a signature made for one purpose never verifies for another.
// This is what keeps a fast-channel CI signature from passing as stable content.
func TestVerifyRejectsOtherPurpose(t *testing.T) {
	k := mustKey(t)
	payload := []byte("rules")
	sig := mustSign(t, k, PurposeContentFast, payload)
	for _, p := range []string{PurposeContentStable, PurposeProfileStable, PurposeAudit, PurposeAuditHead} {
		if err := k.Public().Verify(p, payload, sig); !errors.Is(err, ErrBadSignature) {
			t.Fatalf("purpose %q accepted a %q signature: %v", p, PurposeContentFast, err)
		}
	}
}

// The purpose is framed so that moving bytes between purpose and payload
// cannot produce the same signed message.
func TestPurposeFramingIsUnambiguous(t *testing.T) {
	k := mustKey(t)
	sig := mustSign(t, k, "audit", []byte("-head"))
	if err := k.Public().Verify("audit-head", nil, sig); err == nil {
		t.Fatal("purpose/payload boundary is ambiguous")
	}
}

func TestInvalidPurposeRejected(t *testing.T) {
	k := mustKey(t)
	bad := []string{"", "Audit", "audit/x", "audit\x00", strings.Repeat("a", 65), "a b"}
	for _, p := range bad {
		if _, err := k.Sign(p, []byte("x")); !errors.Is(err, ErrInvalidPurpose) {
			t.Fatalf("Sign accepted purpose %q: %v", p, err)
		}
		if err := k.Public().Verify(p, []byte("x"), Signature{}); !errors.Is(err, ErrInvalidPurpose) {
			t.Fatalf("Verify accepted purpose %q: %v", p, err)
		}
	}
}

func TestKeyFromSeedsIsDeterministic(t *testing.T) {
	edSeed := bytes.Repeat([]byte{1}, 32)
	mlSeed := bytes.Repeat([]byte{2}, 32)
	a, err := NewPrivateKeyFromSeeds(edSeed, mlSeed)
	if err != nil {
		t.Fatalf("NewPrivateKeyFromSeeds: %v", err)
	}
	b, err := NewPrivateKeyFromSeeds(edSeed, mlSeed)
	if err != nil {
		t.Fatalf("NewPrivateKeyFromSeeds: %v", err)
	}
	if a.Public().ID() != b.Public().ID() {
		t.Fatal("same seeds produced different key ids")
	}
	c, err := NewPrivateKeyFromSeeds(edSeed, bytes.Repeat([]byte{3}, 32))
	if err != nil {
		t.Fatalf("NewPrivateKeyFromSeeds: %v", err)
	}
	if a.Public().ID() == c.Public().ID() {
		t.Fatal("key id does not cover the ML-DSA public key")
	}
	if _, err := NewPrivateKeyFromSeeds(edSeed[:31], mlSeed); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("short ed25519 seed accepted: %v", err)
	}
	if _, err := NewPrivateKeyFromSeeds(edSeed, append(bytes.Clone(mlSeed), 0)); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("long ml-dsa seed accepted: %v", err)
	}
}

func TestPublicKeyEncodingRoundTrip(t *testing.T) {
	k := mustKey(t)
	pub := k.Public()

	parsed, err := ParsePublicKey(pub.Bytes())
	if err != nil {
		t.Fatalf("ParsePublicKey: %v", err)
	}
	if parsed.ID() != pub.ID() {
		t.Fatal("binary round trip changed key id")
	}

	text, err := pub.MarshalText()
	if err != nil {
		t.Fatalf("MarshalText: %v", err)
	}
	if !strings.HasPrefix(string(text), publicKeyTextPrefix) {
		t.Fatalf("text form %q lacks prefix", text[:20])
	}
	var fromText PublicKey
	if err := fromText.UnmarshalText(text); err != nil {
		t.Fatalf("UnmarshalText: %v", err)
	}
	if fromText.ID() != pub.ID() {
		t.Fatal("text round trip changed key id")
	}

	if _, err := ParsePublicKey(pub.Bytes()[1:]); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("truncated public key accepted: %v", err)
	}
	var bad PublicKey
	if err := bad.UnmarshalText([]byte("ssh-ed25519 AAAA")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("foreign text key accepted: %v", err)
	}
}

func TestZeroPublicKeyNeverVerifies(t *testing.T) {
	k := mustKey(t)
	sig := mustSign(t, k, PurposeAudit, []byte("x"))
	var zero PublicKey
	if !zero.IsZero() {
		t.Fatal("zero value not reported as zero")
	}
	if err := zero.Verify(PurposeAudit, []byte("x"), sig); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("zero key verified: %v", err)
	}
}

func TestNilPrivateKeyCannotSign(t *testing.T) {
	var k *PrivateKey
	if _, err := k.Sign(PurposeAudit, []byte("x")); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("nil key signed: %v", err)
	}
}
