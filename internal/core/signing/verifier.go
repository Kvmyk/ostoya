package signing

import "fmt"

// Verifier checks that a payload carries valid hybrid signatures for one
// purpose from at least M distinct keys of a fixed trusted set of N keys.
//
// The trusted keys and M are given by the caller at construction and copied;
// nothing in a signed payload can change them.
type Verifier struct {
	purpose string
	m       int
	trusted map[string]PublicKey
}

// NewVerifier returns a Verifier for purpose that requires m valid
// signatures from distinct keys in trusted. It rejects m < 1, m > len(trusted),
// zero keys and duplicate keys.
func NewVerifier(purpose string, m int, trusted []PublicKey) (*Verifier, error) {
	if _, err := domainFor(purpose); err != nil {
		return nil, err
	}
	if len(trusted) == 0 {
		return nil, fmt.Errorf("%w: no trusted keys", ErrInvalidConfig)
	}
	if m < 1 || m > len(trusted) {
		return nil, fmt.Errorf("%w: threshold %d outside 1..%d", ErrInvalidConfig, m, len(trusted))
	}
	set := make(map[string]PublicKey, len(trusted))
	for i, k := range trusted {
		if k.IsZero() {
			return nil, fmt.Errorf("%w: trusted key %d is empty", ErrInvalidConfig, i)
		}
		if _, dup := set[k.ID()]; dup {
			return nil, fmt.Errorf("%w: duplicate trusted key %s", ErrInvalidConfig, k.ID())
		}
		set[k.ID()] = k
	}
	return &Verifier{purpose: purpose, m: m, trusted: set}, nil
}

// Purpose returns the purpose this verifier checks.
func (v *Verifier) Purpose() string { return v.purpose }

// Threshold returns M and N.
func (v *Verifier) Threshold() (m, n int) { return v.m, len(v.trusted) }

// Verify returns nil only if sigs contain valid hybrid signatures over
// payload from at least M distinct trusted keys.
//
// Rules: no signatures is ErrUnsigned. Signatures from unknown keys are
// ignored and do not count. A signature naming a trusted key that does not
// verify fails the whole check with ErrBadSignature, even if the threshold
// is met by other signatures. Several signatures from one key count once.
func (v *Verifier) Verify(payload []byte, sigs []Signature) error {
	if v == nil || len(v.trusted) == 0 || v.m < 1 {
		return fmt.Errorf("%w: verifier not initialised", ErrInvalidConfig)
	}
	present := 0
	valid := make(map[string]struct{}, v.m)
	for _, s := range sigs {
		if s.isBlank() {
			continue
		}
		present++
		key, ok := v.trusted[s.KeyID]
		if !ok {
			continue
		}
		if err := key.Verify(v.purpose, payload, s); err != nil {
			return err
		}
		valid[s.KeyID] = struct{}{}
	}
	if present == 0 {
		return ErrUnsigned
	}
	if len(valid) < v.m {
		return fmt.Errorf("%w: %d of %d required", ErrThreshold, len(valid), v.m)
	}
	return nil
}
