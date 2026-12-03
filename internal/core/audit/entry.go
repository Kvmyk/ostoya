package audit

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/Kvmyk/ostoya/internal/core/signing"
)

const (
	// Version is the format version of entries and heads.
	Version = 1
	// MaxLineSize is the largest accepted log line, without the newline.
	MaxLineSize = 64 << 10
)

// GenesisHash is the prev value of the first entry: 64 hex zeros.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// Errors reported by this package. Verification errors are wrapped in a
// *VerifyError that carries the line number.
var (
	ErrMalformed    = errors.New("audit: malformed entry")
	ErrSequence     = errors.New("audit: entries missing, duplicated or out of order")
	ErrChain        = errors.New("audit: hash chain broken")
	ErrSignature    = errors.New("audit: signature invalid")
	ErrTruncated    = errors.New("audit: log ends before the signed head")
	ErrHeadMismatch = errors.New("audit: last entry does not match the signed head")
	ErrHeadMissing  = errors.New("audit: head checkpoint missing for a non-empty log")
	ErrInvalidEvent = errors.New("audit: invalid event")
	ErrClosed       = errors.New("audit: writer closed")
	ErrBroken       = errors.New("audit: writer stopped after a failed write")
)

// Entry is one line of the audit log. Field order and names are the wire
// format (schemas/audit-entry.json); do not change them.
type Entry struct {
	V      int               `json:"v"`
	Seq    uint64            `json:"seq"`
	Time   string            `json:"time"`
	Actor  string            `json:"actor"`
	Action string            `json:"action"`
	Target string            `json:"target"`
	Data   map[string]string `json:"data"`
	Prev   string            `json:"prev"`
	KeyID  string            `json:"key_id"`
	Sig    *Sig              `json:"sig,omitempty"`
}

// Sig holds the two parts of a hybrid signature, base64 encoded in JSON.
type Sig struct {
	Ed25519 []byte `json:"ed25519"`
	MLDSA65 []byte `json:"mldsa65"`
}

// signature converts the JSON form to a signing.Signature.
func (s *Sig) signature(keyID string) signing.Signature {
	if s == nil {
		return signing.Signature{KeyID: keyID}
	}
	return signing.Signature{KeyID: keyID, Ed25519: s.Ed25519, MLDSA65: s.MLDSA65}
}

// lineHash is the hex SHA-256 of a line without its newline.
func lineHash(line []byte) string {
	sum := sha256.Sum256(line)
	return hex.EncodeToString(sum[:])
}

// sealEntry signs e (ignoring any existing signature) and returns the
// encoded line without the newline. The signature covers the JSON encoding
// of the entry without the sig field, which includes key_id and prev.
func sealEntry(k *signing.PrivateKey, e Entry) ([]byte, error) {
	e.Sig = nil
	payload, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("audit: encode entry: %w", err)
	}
	sig, err := k.Sign(signing.PurposeAudit, payload)
	if err != nil {
		return nil, fmt.Errorf("audit: sign entry: %w", err)
	}
	e.Sig = &Sig{Ed25519: sig.Ed25519, MLDSA65: sig.MLDSA65}
	line, err := json.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("audit: encode entry: %w", err)
	}
	return line, nil
}

// decodeStrict decodes exactly one JSON value into v, rejecting unknown
// fields and trailing data, and then requires that re-encoding v yields the
// input byte for byte. This rejects duplicate keys, case variants, extra
// whitespace and any other form that is not the canonical encoding.
func decodeStrict(line []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: not a valid JSON object", ErrMalformed)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: trailing data after JSON object", ErrMalformed)
	}
	canon, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("%w: cannot re-encode", ErrMalformed)
	}
	if !bytes.Equal(canon, line) {
		return fmt.Errorf("%w: not in canonical form", ErrMalformed)
	}
	return nil
}

// decodeEntry parses a line and checks its shape. It does not check the
// signature, sequence or chain.
func decodeEntry(line []byte) (Entry, error) {
	var e Entry
	if err := decodeStrict(line, &e); err != nil {
		return Entry{}, err
	}
	if e.V != Version {
		return Entry{}, fmt.Errorf("%w: unsupported version %d", ErrMalformed, e.V)
	}
	if err := checkTime(e.Time); err != nil {
		return Entry{}, err
	}
	if e.Actor == "" || e.Action == "" {
		return Entry{}, fmt.Errorf("%w: actor and action are required", ErrMalformed)
	}
	if e.Data == nil {
		return Entry{}, fmt.Errorf("%w: data must be an object", ErrMalformed)
	}
	if !isHash(e.Prev) {
		return Entry{}, fmt.Errorf("%w: prev is not a hex SHA-256", ErrMalformed)
	}
	return e, nil
}

// checkTime requires a UTC RFC 3339 timestamp in the form the writer emits.
func checkTime(s string) error {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil || t.UTC().Format(time.RFC3339Nano) != s {
		return fmt.Errorf("%w: time must be UTC RFC 3339", ErrMalformed)
	}
	return nil
}

func isHash(s string) bool {
	if len(s) != sha256.Size*2 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
