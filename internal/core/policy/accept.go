package policy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Kvmyk/ostoya/internal/core/audit"
	"github.com/Kvmyk/ostoya/internal/core/signing"
	"github.com/Kvmyk/ostoya/policies"
)

// Audit actions that record the accepted profile. The last of them in the
// verified audit log is the current state.
const (
	ActionAccept    = "policy.accept"
	ActionDowngrade = "policy.downgrade"
)

// baselineSource returns the embedded baseline envelope. Tests replace it.
var baselineSource = policies.BaselineProfile

// AuditLog locates the local audit log and the key that signs it.
type AuditLog struct {
	// Path is the audit log (JSON Lines).
	Path string
	// HeadPath is the head checkpoint. Default: audit.HeadPathFor(Path).
	HeadPath string
	// Key is the local audit key. Its public half verifies the log.
	Key *signing.PrivateKey
}

func (l AuditLog) headPath() string {
	if l.HeadPath != "" {
		return l.HeadPath
	}
	return audit.HeadPathFor(filepath.Clean(l.Path))
}

// AcceptOptions control Accept.
type AcceptOptions struct {
	// AllowDowngrade is the --allow-downgrade flag. Without it a weaker
	// profile is refused with ErrDowngrade.
	AllowDowngrade bool
	// Confirm asks the operator to confirm a downgrade. It receives a prompt
	// that lists the violations and asks for "name@version"; the answer must
	// be exactly that (surrounding white space ignored). The CLI supplies a
	// TTY prompt; without Confirm a downgrade is refused.
	Confirm func(prompt string) (string, error)
	// Actor is recorded in the audit entry. Default: "ostoya".
	Actor string
}

// Outcome is the result of Accept.
type Outcome string

// Outcomes.
const (
	// Accepted: the profile is not weaker; a policy.accept entry was written.
	Accepted Outcome = "accepted"
	// Unchanged: the profile is already the accepted one; nothing written.
	Unchanged Outcome = "unchanged"
	// Downgraded: a confirmed downgrade; a policy.downgrade entry was written.
	Downgraded Outcome = "downgraded"
)

// Record is an accepted profile as recorded in the audit log.
type Record struct {
	Name         string
	Version      uint64
	Digest       string
	MinimumLevel int
	// Action is ActionAccept or ActionDowngrade.
	Action string
	// Seq and Time locate the audit entry.
	Seq  uint64
	Time string
}

// Decision describes what Accept did.
type Decision struct {
	Outcome Outcome
	// Previous is the profile accepted before, or nil.
	Previous *Record
	// Violations lists how the profile is weaker than the last accepted
	// profile or the embedded baseline. Empty unless downgrading.
	Violations []string
}

// LoadBaseline verifies and returns the baseline profile embedded in the
// binary. ok is false if this build ships none. A shipped baseline that does
// not verify is an error, never "no baseline".
func LoadBaseline(v *signing.Verifier) (baseline Verified, ok bool, err error) {
	b, ok := baselineSource()
	if !ok {
		return Verified{}, false, nil
	}
	baseline, err = Load(b, v)
	if err != nil {
		return Verified{}, true, fmt.Errorf("embedded baseline profile: %w", err)
	}
	return baseline, true, nil
}

// Accept makes cand the accepted profile if it is not weaker than the last
// accepted profile (from the verified audit log, across all profile names)
// and the embedded baseline. The acceptance is recorded as a signed,
// fsynced audit entry before Accept returns success; if the entry cannot be
// written, the profile is not accepted.
//
// A weaker profile is refused with ErrDowngrade unless opts.AllowDowngrade
// is set and opts.Confirm returns "name@version"; then a policy.downgrade
// entry with the violations is written first. Level-0 algorithms and bad
// signatures cannot be accepted at all: Load already rejects them, and cand
// can only come from Load.
//
// If the audit log does not verify, Accept refuses (ErrAuditUnverified).
// Only one process may write the audit log at a time (docs/adr/0002).
func Accept(ctx context.Context, cand Verified, log AuditLog, opts AcceptOptions) (d Decision, err error) {
	if cand.IsZero() {
		return Decision{}, fmt.Errorf("%w: profile was not verified by Load", ErrSignature)
	}
	if log.Key == nil || log.Key.Public().IsZero() {
		return Decision{}, fmt.Errorf("%w: no audit key", ErrAuditUnverified)
	}
	t, err := levelTable()
	if err != nil {
		return Decision{}, fmt.Errorf("%w: level table: %w", ErrInvalid, err)
	}
	floor, haveFloor, err := LoadBaseline(cand.verifier)
	if err != nil {
		return Decision{}, err
	}

	w, err := audit.Open(ctx, log.Path, log.Key, audit.Options{HeadPath: log.headPath()})
	if err != nil {
		return Decision{}, fmt.Errorf("%w: %w", ErrAuditUnverified, err)
	}
	defer func() {
		if cerr := w.Close(); cerr != nil && err == nil {
			err = fmt.Errorf("%w: close audit log: %w", ErrAuditWrite, cerr)
		}
	}()
	prev, prevProfile, err := readState(ctx, log.Path, log.headPath(), []signing.PublicKey{log.Key.Public()})
	if err != nil {
		return Decision{}, err
	}
	d.Previous = prev

	var floorViolations []string
	if haveFloor {
		floorViolations = violations(t, floor.profile, floor.digest, cand.profile, cand.digest, "embedded baseline")
	}
	var vs []string
	switch {
	case prev != nil && prev.Digest == cand.digest:
		// Already accepted. A confirmed downgrade stays confirmed; an earlier
		// acceptance must still respect the floor of this binary.
		if prev.Action == ActionDowngrade || len(floorViolations) == 0 {
			d.Outcome = Unchanged
			return d, nil
		}
		vs = floorViolations
	case prev != nil:
		vs = append(violations(t, prevProfile, prev.Digest, cand.profile, cand.digest, "last accepted profile"), floorViolations...)
	default:
		vs = floorViolations
	}

	action := ActionAccept
	if len(vs) > 0 {
		d.Violations = vs
		if !opts.AllowDowngrade {
			return d, fmt.Errorf("%w: %s", ErrDowngrade, strings.Join(vs, "; "))
		}
		if err := confirm(cand.profile, vs, opts.Confirm); err != nil {
			return d, err
		}
		action = ActionDowngrade
	}
	if _, err := w.Append(ctx, entryFor(action, cand, prev, vs, opts.Actor)); err != nil {
		return d, fmt.Errorf("%w: %w", ErrAuditWrite, err)
	}
	d.Outcome = Accepted
	if action == ActionDowngrade {
		d.Outcome = Downgraded
	}
	return d, nil
}

// confirm asks the operator to type name@version.
func confirm(p Profile, vs []string, ask func(string) (string, error)) error {
	want := p.Metadata.Name + "@" + strconv.FormatUint(p.Metadata.Version, 10)
	if ask == nil {
		return fmt.Errorf("%w: %w: no confirmation prompt available", ErrDowngrade, ErrNotConfirmed)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Profile %s weakens the crypto policy:\n", want)
	for _, v := range vs {
		fmt.Fprintf(&b, "  - %s\n", v)
	}
	fmt.Fprintf(&b, "Type %s to accept this downgrade: ", want)
	answer, err := ask(b.String())
	if err != nil {
		return fmt.Errorf("%w: %w: %w", ErrDowngrade, ErrNotConfirmed, err)
	}
	if strings.TrimSpace(answer) != want {
		return fmt.Errorf("%w: %w: the answer did not match %s", ErrDowngrade, ErrNotConfirmed, want)
	}
	return nil
}

func entryFor(action string, cand Verified, prev *Record, vs []string, actor string) audit.Event {
	if actor == "" {
		actor = "ostoya"
	}
	m := cand.profile.Metadata
	data := map[string]string{
		"name":         m.Name,
		"version":      strconv.FormatUint(m.Version, 10),
		"digest":       cand.digest,
		"minimumLevel": strconv.Itoa(cand.profile.Spec.MinimumLevel),
		"profile":      base64.StdEncoding.EncodeToString(cand.payload),
	}
	if prev != nil {
		data["previousName"] = prev.Name
		data["previousVersion"] = strconv.FormatUint(prev.Version, 10)
		data["previousDigest"] = prev.Digest
	}
	if len(vs) > 0 {
		data["violations"] = strings.Join(vs, "; ")
	}
	return audit.Event{Actor: actor, Action: action, Target: m.Name, Data: data}
}

// Current returns the accepted profile recorded in the audit log, or nil if
// none is recorded. The log is verified with trusted (and the head, if
// headPath is not empty or the default head exists); any failure is
// ErrAuditUnverified.
func Current(ctx context.Context, logPath, headPath string, trusted []signing.PublicKey) (*Record, error) {
	if headPath == "" {
		headPath = audit.HeadPathFor(filepath.Clean(logPath))
	}
	r, _, err := readState(ctx, logPath, headPath, trusted)
	return r, err
}

// readState verifies the audit log and head in one pass and returns the last
// policy entry. The log is read once: the entry used is from the bytes that
// were verified.
func readState(ctx context.Context, logPath, headPath string, trusted []signing.PublicKey) (*Record, Profile, error) {
	fail := func(err error) (*Record, Profile, error) {
		return nil, Profile{}, fmt.Errorf("%w: %w", ErrAuditUnverified, err)
	}
	var head *audit.Head
	hb, err := os.ReadFile(filepath.Clean(headPath))
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return fail(err)
	default:
		if head, err = audit.ParseHead(hb, trusted); err != nil {
			return fail(err)
		}
	}
	f, err := os.Open(filepath.Clean(logPath))
	if errors.Is(err, os.ErrNotExist) {
		if head != nil {
			return fail(errors.New("audit log missing but its head exists"))
		}
		return nil, Profile{}, nil
	}
	if err != nil {
		return fail(err)
	}
	defer func() { _ = f.Close() }()
	tap := &lineTap{r: f}
	res, err := audit.Verify(ctx, tap, trusted, head)
	if err != nil {
		return fail(err)
	}
	if head == nil && res.Entries > 0 {
		return fail(audit.ErrHeadMissing)
	}
	if tap.err != nil {
		return fail(tap.err)
	}
	if tap.last == nil {
		return nil, Profile{}, nil
	}
	r, p, err := decodeRecord(*tap.last)
	if err != nil {
		return fail(err)
	}
	return r, p, nil
}

// lineTap passes a log through to audit.Verify and keeps the last policy
// entry it sees. Values in a line are JSON-escaped, so the action field can
// only match as the real field; the match is confirmed by decoding.
type lineTap struct {
	r    io.Reader
	buf  []byte
	last *audit.Entry
	err  error
}

var policyMarkers = [][]byte{
	[]byte(`,"action":"` + ActionAccept + `",`),
	[]byte(`,"action":"` + ActionDowngrade + `",`),
}

func (l *lineTap) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	l.buf = append(l.buf, p[:n]...)
	for {
		i := bytes.IndexByte(l.buf, '\n')
		if i < 0 {
			break
		}
		l.line(l.buf[:i])
		l.buf = l.buf[i+1:]
	}
	if len(l.buf) > audit.MaxLineSize+1 {
		// audit.Verify rejects the over-long line; stop buffering it.
		l.buf = l.buf[:0]
	}
	return n, err
}

func (l *lineTap) line(b []byte) {
	if !bytes.Contains(b, policyMarkers[0]) && !bytes.Contains(b, policyMarkers[1]) {
		return
	}
	var e audit.Entry
	if err := json.Unmarshal(b, &e); err != nil {
		l.err = fmt.Errorf("policy entry: %w", err)
		return
	}
	if e.Action == ActionAccept || e.Action == ActionDowngrade {
		l.last = &e
	}
}

// decodeRecord rebuilds the accepted profile from its audit entry and checks
// that the entry is self-consistent. The profile is judged later with the
// current level table, so it is not validated against it here.
func decodeRecord(e audit.Entry) (*Record, Profile, error) {
	payload, err := base64.StdEncoding.Strict().DecodeString(e.Data["profile"])
	if err != nil {
		return nil, Profile{}, fmt.Errorf("policy entry seq %d: profile is not base64", e.Seq)
	}
	p, err := decodeCanonical(payload)
	if err != nil {
		return nil, Profile{}, fmt.Errorf("policy entry seq %d: %w", e.Seq, err)
	}
	sum := sha256.Sum256(payload)
	r := &Record{
		Name:         p.Metadata.Name,
		Version:      p.Metadata.Version,
		Digest:       hex.EncodeToString(sum[:]),
		MinimumLevel: p.Spec.MinimumLevel,
		Action:       e.Action,
		Seq:          e.Seq,
		Time:         e.Time,
	}
	if e.Data["digest"] != r.Digest || e.Data["name"] != r.Name ||
		e.Data["version"] != strconv.FormatUint(r.Version, 10) || e.Data["minimumLevel"] != strconv.Itoa(r.MinimumLevel) {
		return nil, Profile{}, fmt.Errorf("policy entry seq %d is inconsistent with its profile", e.Seq)
	}
	return r, p, nil
}
