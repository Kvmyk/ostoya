package apply

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
)

// ID identifies one apply transaction. It is exactly 32 lowercase hex
// characters from crypto/rand. The root helper on the host accepts nothing
// else, so an ID can safely become part of a path there.
type ID string

var idPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// NewID returns a fresh random ID.
func NewID() (ID, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("apply: new id: %w", err)
	}
	return ID(hex.EncodeToString(b[:])), nil
}

// ParseID accepts only the form NewID produces.
func ParseID(s string) (ID, error) {
	if !idPattern.MatchString(s) {
		return "", fmt.Errorf("%w: an apply id is 32 lowercase hex characters", ErrInvalid)
	}
	return ID(s), nil
}

// String returns the ID.
func (id ID) String() string { return string(id) }
