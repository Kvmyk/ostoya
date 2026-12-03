package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/Kvmyk/ostoya/internal/crypto/inventory"
	"github.com/Kvmyk/ostoya/internal/crypto/level"
)

const (
	apiVersion  = "ostoya.dev/v1"
	profileKind = "CryptoProfile"
	// maxPayloadSize keeps a profile small enough to be recorded whole in one
	// audit entry (audit.MaxLineSize is 64 KiB).
	maxPayloadSize = 16 << 10
	// maxDepth bounds JSON nesting during the duplicate key check.
	maxDepth = 16
)

var (
	// profileName must not contain '@' (used in the confirmation text) or
	// any character that could confuse a terminal or a log reader.
	profileName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	// algorithmName matches the level table names and excludes ':', which
	// separates the bit size in category:name[:bits] keys.
	algorithmName = regexp.MustCompile(`^[A-Za-z0-9._@+-]{1,128}$`)
)

// levelTable is the embedded level table (policies/crypto-levels.json).
var levelTable = sync.OnceValues(level.Default)

// invalid wraps a validation failure in ErrInvalid.
func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Canonicalize checks a profile document (any JSON whitespace) and returns
// its canonical encoding, which is what maintainers sign. It applies every
// check that Load applies after the signature check. It returns bytes, not a
// Profile: the only way to obtain a usable profile is Load.
func Canonicalize(doc []byte) ([]byte, error) {
	if len(doc) > 4*maxPayloadSize {
		return nil, invalid("profile document larger than %d bytes", 4*maxPayloadSize)
	}
	var p Profile
	if err := decodeExact(doc, &p); err != nil {
		return nil, fmt.Errorf("%w: profile: %w", ErrInvalid, err)
	}
	if err := validate(p); err != nil {
		return nil, err
	}
	out, err := json.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("%w: encode profile: %w", ErrInvalid, err)
	}
	if len(out) > maxPayloadSize {
		return nil, invalid("canonical profile larger than %d bytes", maxPayloadSize)
	}
	return out, nil
}

// parseCanonical decodes a signed payload, which must be exactly the
// canonical encoding, and validates it against the level table.
func parseCanonical(payload []byte) (Profile, error) {
	p, err := decodeCanonical(payload)
	if err != nil {
		return Profile{}, err
	}
	if err := validate(p); err != nil {
		return Profile{}, err
	}
	return p, nil
}

// decodeCanonical decodes a payload that must be the canonical encoding of a
// Profile. It does not consult the level table.
func decodeCanonical(payload []byte) (Profile, error) {
	if len(payload) == 0 || len(payload) > maxPayloadSize {
		return Profile{}, invalid("payload size %d outside 1..%d", len(payload), maxPayloadSize)
	}
	var p Profile
	if err := decodeExact(payload, &p); err != nil {
		return Profile{}, fmt.Errorf("%w: profile: %w", ErrInvalid, err)
	}
	canon, err := json.Marshal(p)
	if err != nil || !bytes.Equal(canon, payload) {
		return Profile{}, invalid("profile is not in canonical form (sign it with tools/profilesign)")
	}
	return p, nil
}

// decodeExact decodes exactly one JSON value into v. It rejects duplicate
// object keys, unknown fields, keys that match a field only case-insensitively
// and trailing data. encoding/json alone accepts the last three silently.
func decodeExact(data []byte, v any) error {
	if err := checkDuplicateKeys(data); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the document")
	}
	encoded, err := json.Marshal(v)
	if err != nil {
		return fmt.Errorf("re-encode: %w", err)
	}
	var in, out any
	if err := json.Unmarshal(data, &in); err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	if err := json.Unmarshal(encoded, &out); err != nil {
		return fmt.Errorf("re-encode: %w", err)
	}
	if !keysKnown(in, out) {
		return errors.New("field names must match exactly (case-sensitive)")
	}
	return nil
}

// keysKnown reports whether every object key in "in" exists with the same
// spelling at the same place in "out".
func keysKnown(in, out any) bool {
	switch iv := in.(type) {
	case map[string]any:
		ov, ok := out.(map[string]any)
		if !ok {
			return false
		}
		for k, x := range iv {
			y, ok := ov[k]
			if !ok || !keysKnown(x, y) {
				return false
			}
		}
	case []any:
		ov, ok := out.([]any)
		if !ok {
			return len(iv) == 0
		}
		if len(ov) != len(iv) {
			return false
		}
		for i := range iv {
			if !keysKnown(iv[i], ov[i]) {
				return false
			}
		}
	}
	return true
}

// checkDuplicateKeys walks the token stream and rejects an object with the
// same key twice, nesting deeper than maxDepth and trailing data.
func checkDuplicateKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := walkValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the document")
	}
	return nil
}

func walkValue(dec *json.Decoder, depth int) error {
	if depth > maxDepth {
		return errors.New("nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return fmt.Errorf("decode: %w", err)
			}
			k, ok := kt.(string)
			if !ok {
				return errors.New("object key is not a string")
			}
			if seen[k] {
				return fmt.Errorf("duplicate key %q", k)
			}
			seen[k] = true
			if err := walkValue(dec, depth+1); err != nil {
				return err
			}
		}
	case '[':
		for dec.More() {
			if err := walkValue(dec, depth+1); err != nil {
				return err
			}
		}
	default:
		return errors.New("unexpected delimiter")
	}
	if _, err := dec.Token(); err != nil {
		return fmt.Errorf("decode: %w", err)
	}
	return nil
}

// judge returns the level table's verdict on one category:name[:bits] key.
func judge(t level.Table, algorithm string) level.Verdict {
	// Classify reports ErrNotAssessed for a single non-key-exchange entry;
	// only the per-algorithm verdict is used here.
	r, _ := t.Classify(inventory.State{Algorithms: []string{algorithm}})
	if len(r.Algorithms) != 1 {
		return level.Verdict{Algorithm: algorithm, Status: level.Unknown}
	}
	return r.Algorithms[0]
}

// certKey is the cert-key entry of the level table for the certificate
// settings, or "" if the settings are inconsistent with the table.
func certKey(t level.Table, c Certificates) string {
	base := level.CertKey + ":" + c.KeyType
	if !algorithmName.MatchString(c.KeyType) || c.KeyBits < 0 {
		return ""
	}
	sizeless := judge(t, base).Status == level.Allowed
	switch {
	case c.KeyBits == 0 && sizeless:
		return base
	case c.KeyBits > 0 && !sizeless:
		return base + ":" + strconv.Itoa(c.KeyBits)
	default:
		// keyBits is required exactly for types the table sizes (rsa, ecdsa).
		return ""
	}
}

// list is one algorithm list of a profile and its level table category.
type list struct {
	field    string
	category string
	names    []string
}

func lists(p Profile) []list {
	return []list{
		{"tls.protocols", level.TLSProto, p.Spec.TLS.Protocols},
		{"tls.groups", level.TLSGroup, p.Spec.TLS.Groups},
		{"ssh.kex", level.SSHKex, p.Spec.SSH.Kex},
		{"ssh.hostKeys", level.SSHHostKey, p.Spec.SSH.HostKeys},
	}
}

// validate checks a decoded profile: metadata, and every algorithm against
// the level table. No algorithm may be unknown or at level 0, and the best
// key exchange of ssh.kex and tls.groups must reach minimumLevel.
func validate(p Profile) error {
	t, err := levelTable()
	if err != nil {
		return fmt.Errorf("%w: level table: %w", ErrInvalid, err)
	}
	if p.APIVersion != apiVersion || p.Kind != profileKind {
		return invalid("apiVersion must be %s and kind %s", apiVersion, profileKind)
	}
	if err := validateMetadata(p.Metadata); err != nil {
		return err
	}
	s := p.Spec
	if s.MinimumLevel < 1 || s.MinimumLevel > 3 {
		return invalid("minimumLevel must be 1 to 3, got %d", s.MinimumLevel)
	}
	for _, l := range lists(p) {
		if len(l.names) == 0 {
			return invalid("%s must not be empty", l.field)
		}
		best := 0
		for i, name := range l.names {
			if !algorithmName.MatchString(name) {
				return invalid("%s[%d] is not a valid algorithm name", l.field, i)
			}
			if slices.Index(l.names, name) != i {
				return invalid("%s lists %s twice", l.field, name)
			}
			v := judge(t, l.category+":"+name)
			switch {
			case v.Status == level.Forbidden:
				return invalid("%s lists %s, which is level 0 (forbidden)", l.field, name)
			case v.Status != level.Allowed || v.Level < 1:
				return invalid("%s lists %s, which is not in the level table as %s", l.field, name, l.category)
			}
			best = max(best, v.Level)
		}
		if (l.category == level.SSHKex || l.category == level.TLSGroup) && best < s.MinimumLevel {
			return invalid("best %s entry is level %d, below minimumLevel %d", l.field, best, s.MinimumLevel)
		}
	}
	key := certKey(t, s.Certificates)
	if key == "" {
		return invalid("certificates: keyType %q with keyBits %d is not in the level table", s.Certificates.KeyType, s.Certificates.KeyBits)
	}
	if v := judge(t, key); v.Status != level.Allowed || v.Level < 1 {
		return invalid("certificates: %s is level 0 (forbidden) or unknown", key)
	}
	if s.Certificates.MaxLifetimeDays < 1 {
		return invalid("certificates.maxLifetimeDays must be at least 1")
	}
	if s.WireGuard.PSKRotationDays < 1 {
		return invalid("wireguard.pskRotationDays must be at least 1")
	}
	// WireGuard has no key exchange choice: its level is set by the preshared
	// key (ADR 0006), at most the level of wg-psk:present.
	present := judge(t, level.WGPSK+":present")
	got := judge(t, level.WGPSK+":absent")
	if s.WireGuard.RequirePSK {
		got = present
	}
	if present.Status != level.Allowed || got.Status != level.Allowed {
		return invalid("level table lacks wg-psk entries")
	}
	if got.Level < min(s.MinimumLevel, present.Level) {
		return invalid("wireguard without a preshared key is level %d, below minimumLevel %d", got.Level, s.MinimumLevel)
	}
	return nil
}

func validateMetadata(m Metadata) error {
	if !profileName.MatchString(m.Name) {
		return invalid("metadata.name must match %s", profileName)
	}
	if m.Version < 1 {
		return invalid("metadata.version must be at least 1")
	}
	if d, err := time.Parse(time.DateOnly, m.Issued); err != nil || d.Format(time.DateOnly) != m.Issued {
		return invalid("metadata.issued must be a date (YYYY-MM-DD)")
	}
	if len(m.Sources) == 0 {
		return invalid("metadata.sources must list at least one official source")
	}
	for i, s := range m.Sources {
		u, err := url.Parse(s)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || len(s) > 512 {
			return invalid("metadata.sources[%d] must be an https URL", i)
		}
		if slices.Index(m.Sources, s) != i {
			return invalid("metadata.sources lists a source twice")
		}
	}
	return nil
}
