package signing

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

// Purposes used across ostoya. Each purpose is a separate signing domain.
const (
	// PurposeAudit signs audit log entries.
	PurposeAudit = "audit"
	// PurposeAuditHead signs the audit head checkpoint.
	PurposeAuditHead = "audit-head"
	// PurposeProfileStable signs crypto policy profiles (maintainers, stable channel).
	PurposeProfileStable = "profile-stable"
	// PurposeContentStable signs content packs of the stable channel (maintainers).
	PurposeContentStable = "content-stable"
	// PurposeContentFast signs content packs of the fast channel (CI key).
	PurposeContentFast = "content-fast"
)

const (
	// domainPrefix starts every signed message and ML-DSA context.
	domainPrefix = "ostoya/v1/"
	// keyIDDomain separates key ID hashing from any other SHA-256 use.
	keyIDDomain = "ostoya/v1/key-id"
	// maxPurposeLen keeps the ML-DSA context well below its 255-byte limit.
	maxPurposeLen = 64
	// seedSize is the size of each private seed (Ed25519 and ML-DSA).
	seedSize = 32
	// publicKeySize is the size of an encoded hybrid public key.
	publicKeySize = ed25519.PublicKeySize + mldsa.MLDSA65PublicKeySize
	// publicKeyTextPrefix marks the text form of a hybrid public key.
	publicKeyTextPrefix = "ostoya-hybrid-v1:"
	// redacted replaces private key material in every printed or encoded form.
	redacted = "[REDACTED]"
)

// Errors returned by this package. They never contain key or signature bytes.
var (
	ErrUnsigned           = errors.New("signing: no signature")
	ErrBadSignature       = errors.New("signing: invalid signature")
	ErrThreshold          = errors.New("signing: not enough valid signatures from trusted keys")
	ErrInvalidKey         = errors.New("signing: invalid key")
	ErrInvalidPurpose     = errors.New("signing: invalid purpose")
	ErrInvalidConfig      = errors.New("signing: invalid verifier configuration")
	ErrKeyFilePermissions = errors.New("signing: key file permissions too open")
)

// Signature is a hybrid signature made by one key. Both parts are required.
type Signature struct {
	// KeyID is the hex SHA-256 identifier of the signing public key.
	KeyID string `json:"key_id"`
	// Ed25519 is the Ed25519 signature (64 bytes).
	Ed25519 []byte `json:"ed25519"`
	// MLDSA65 is the ML-DSA-65 signature (3309 bytes).
	MLDSA65 []byte `json:"mldsa65"`
}

// isBlank reports whether the signature carries nothing at all.
func (s Signature) isBlank() bool {
	return s.KeyID == "" && len(s.Ed25519) == 0 && len(s.MLDSA65) == 0
}

// PublicKey is a hybrid Ed25519 + ML-DSA-65 public key. The zero value is
// not a valid key and never verifies anything.
type PublicKey struct {
	ed ed25519.PublicKey
	ml *mldsa.PublicKey
	id string
}

// newPublicKey builds a PublicKey and computes its ID.
func newPublicKey(ed ed25519.PublicKey, ml *mldsa.PublicKey) PublicKey {
	h := sha256.New()
	h.Write([]byte(keyIDDomain))
	h.Write([]byte{0})
	h.Write(ed)
	h.Write(ml.Bytes())
	return PublicKey{ed: bytes.Clone(ed), ml: ml, id: hex.EncodeToString(h.Sum(nil))}
}

// ParsePublicKey decodes a public key from its binary form: the 32-byte
// Ed25519 key followed by the 1952-byte ML-DSA-65 key.
func ParsePublicKey(b []byte) (PublicKey, error) {
	if len(b) != publicKeySize {
		return PublicKey{}, fmt.Errorf("%w: public key must be %d bytes, got %d", ErrInvalidKey, publicKeySize, len(b))
	}
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b[ed25519.PublicKeySize:])
	if err != nil {
		return PublicKey{}, fmt.Errorf("%w: ML-DSA-65 public key rejected", ErrInvalidKey)
	}
	return newPublicKey(ed25519.PublicKey(b[:ed25519.PublicKeySize]), ml), nil
}

// IsZero reports whether p is the zero value.
func (p PublicKey) IsZero() bool {
	return p.ml == nil || len(p.ed) != ed25519.PublicKeySize
}

// ID returns the key identifier: hex SHA-256 over a domain tag and both
// public keys.
func (p PublicKey) ID() string { return p.id }

// Bytes returns the binary form accepted by ParsePublicKey.
func (p PublicKey) Bytes() []byte {
	if p.IsZero() {
		return nil
	}
	out := make([]byte, 0, publicKeySize)
	out = append(out, p.ed...)
	return append(out, p.ml.Bytes()...)
}

// MarshalText encodes the key as "ostoya-hybrid-v1:" + base64(Bytes()).
func (p PublicKey) MarshalText() ([]byte, error) {
	if p.IsZero() {
		return nil, fmt.Errorf("%w: zero public key", ErrInvalidKey)
	}
	return []byte(publicKeyTextPrefix + base64.StdEncoding.EncodeToString(p.Bytes())), nil
}

// UnmarshalText decodes the form produced by MarshalText.
func (p *PublicKey) UnmarshalText(text []byte) error {
	s, ok := strings.CutPrefix(string(text), publicKeyTextPrefix)
	if !ok {
		return fmt.Errorf("%w: missing %q prefix", ErrInvalidKey, publicKeyTextPrefix)
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(s)
	if err != nil {
		return fmt.Errorf("%w: bad base64", ErrInvalidKey)
	}
	k, err := ParsePublicKey(raw)
	if err != nil {
		return err
	}
	*p = k
	return nil
}

// String returns the key ID, which is safe to log.
func (p PublicKey) String() string {
	if p.IsZero() {
		return "signing.PublicKey(zero)"
	}
	return "signing.PublicKey(" + p.id + ")"
}

// Verify checks a single hybrid signature for the given purpose. Both the
// Ed25519 and the ML-DSA-65 parts must verify, and the signature's KeyID
// must match p.
func (p PublicKey) Verify(purpose string, payload []byte, sig Signature) error {
	domain, err := domainFor(purpose)
	if err != nil {
		return err
	}
	if p.IsZero() {
		return fmt.Errorf("%w: zero public key", ErrInvalidKey)
	}
	if sig.isBlank() {
		return ErrUnsigned
	}
	if sig.KeyID != p.id {
		return fmt.Errorf("%w: key id does not match key %s", ErrBadSignature, p.id)
	}
	if len(sig.Ed25519) != ed25519.SignatureSize || len(sig.MLDSA65) != mldsa.MLDSA65SignatureSize {
		return fmt.Errorf("%w: incomplete hybrid signature from key %s", ErrBadSignature, p.id)
	}
	msg := message(domain, payload)
	edOK := ed25519.Verify(p.ed, msg, sig.Ed25519)
	mlErr := mldsa.Verify(p.ml, msg, sig.MLDSA65, &mldsa.Options{Context: domain})
	if !edOK || mlErr != nil {
		return fmt.Errorf("%w: key %s", ErrBadSignature, p.id)
	}
	return nil
}

// PrivateKey is a hybrid Ed25519 + ML-DSA-65 private key. Its secret parts
// sit behind a pointer so that reflection-based printing of a struct holding
// a PrivateKey value shows only an address. Every fmt verb, JSON and text
// encoding prints a redaction marker instead of the key.
type PrivateKey struct {
	s *secret
}

// secret holds only pointers: fmt's bad-verb path prints a pointer to a
// struct at depth 0 with its fields, so the fields themselves must be
// pointers (printed as addresses) and never byte slices.
type secret struct {
	ed  *ed25519.PrivateKey
	ml  *mldsa.PrivateKey
	pub PublicKey
}

// GenerateKey creates a new hybrid key from the system CSPRNG.
func GenerateKey() (*PrivateKey, error) {
	_, ed, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, fmt.Errorf("signing: generate Ed25519 key: %w", err)
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("signing: generate ML-DSA-65 key: %w", err)
	}
	return newPrivateKey(ed, ml), nil
}

// NewPrivateKeyFromSeeds rebuilds a key from its two 32-byte seeds.
func NewPrivateKeyFromSeeds(ed25519Seed, mldsaSeed []byte) (*PrivateKey, error) {
	if len(ed25519Seed) != seedSize || len(mldsaSeed) != seedSize {
		return nil, fmt.Errorf("%w: seeds must be %d bytes each", ErrInvalidKey, seedSize)
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mldsaSeed)
	if err != nil {
		return nil, fmt.Errorf("%w: ML-DSA-65 seed rejected", ErrInvalidKey)
	}
	return newPrivateKey(ed25519.NewKeyFromSeed(ed25519Seed), ml), nil
}

func newPrivateKey(ed ed25519.PrivateKey, ml *mldsa.PrivateKey) *PrivateKey {
	pub, _ := ed.Public().(ed25519.PublicKey)
	return &PrivateKey{s: &secret{ed: &ed, ml: ml, pub: newPublicKey(pub, ml.PublicKey())}}
}

func (k *PrivateKey) valid() bool {
	return k != nil && k.s != nil && k.s.ed != nil && len(*k.s.ed) == ed25519.PrivateKeySize && k.s.ml != nil
}

// Public returns the public half of the key.
func (k *PrivateKey) Public() PublicKey {
	if !k.valid() {
		return PublicKey{}
	}
	return k.s.pub
}

// Sign produces a hybrid signature over payload for the given purpose.
func (k *PrivateKey) Sign(purpose string, payload []byte) (Signature, error) {
	domain, err := domainFor(purpose)
	if err != nil {
		return Signature{}, err
	}
	if !k.valid() {
		return Signature{}, fmt.Errorf("%w: missing private key", ErrInvalidKey)
	}
	msg := message(domain, payload)
	mlSig, err := k.s.ml.Sign(nil, msg, &mldsa.Options{Context: domain})
	if err != nil {
		return Signature{}, fmt.Errorf("signing: ML-DSA-65 sign: %w", err)
	}
	return Signature{
		KeyID:   k.s.pub.id,
		Ed25519: ed25519.Sign(*k.s.ed, msg),
		MLDSA65: mlSig,
	}, nil
}

// seeds returns copies of the two private seeds. Only the key file writer uses it.
func (k *PrivateKey) seeds() (edSeed, mlSeed []byte) {
	return bytes.Clone(k.s.ed.Seed()), k.s.ml.Bytes()
}

// String implements fmt.Stringer without revealing key material.
func (k PrivateKey) String() string { return "signing.PrivateKey" + redacted }

// GoString implements fmt.GoStringer without revealing key material.
func (k PrivateKey) GoString() string { return k.String() }

// Format implements fmt.Formatter so that every verb prints the redaction marker.
func (k PrivateKey) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, k.String()) }

// MarshalJSON encodes the key as a redaction marker, never as key material.
func (k PrivateKey) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

// MarshalText encodes the key as a redaction marker, never as key material.
func (k PrivateKey) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// domainFor validates purpose and returns its signing domain.
func domainFor(purpose string) (string, error) {
	if len(purpose) == 0 || len(purpose) > maxPurposeLen {
		return "", fmt.Errorf("%w: length must be 1..%d", ErrInvalidPurpose, maxPurposeLen)
	}
	for i := 0; i < len(purpose); i++ {
		c := purpose[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return "", fmt.Errorf("%w: only a-z, 0-9 and '-' are allowed", ErrInvalidPurpose)
		}
	}
	return domainPrefix + purpose, nil
}

// message frames the signed bytes: domain, a zero byte, then the payload.
// The domain never contains a zero byte, so the framing is unambiguous.
func message(domain string, payload []byte) []byte {
	msg := make([]byte, 0, len(domain)+1+len(payload))
	msg = append(msg, domain...)
	msg = append(msg, 0)
	return append(msg, payload...)
}
