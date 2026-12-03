package policy

import "errors"

// Errors returned by this package. Every rejection wraps exactly one of
// them, so callers and tests use errors.Is. None of them is a warning: a
// profile that fails any check is not used. Messages never contain key or
// signature bytes.
var (
	// ErrInvalid: the envelope or profile is malformed, not in canonical
	// form, names an algorithm missing from the level table, lists a level-0
	// algorithm or cannot reach its minimumLevel.
	ErrInvalid = errors.New("policy: invalid profile")
	// ErrSignature: the profile is unsigned, a signature is invalid or the
	// M-of-N threshold of trusted maintainer keys is not met (invariant 5).
	ErrSignature = errors.New("policy: profile signature rejected")
	// ErrNoTrustedKeys: no maintainer key is trusted, so no profile can be
	// accepted. This is the state of a build without embedded keys.
	ErrNoTrustedKeys = errors.New("policy: no trusted profile signing keys")
	// ErrDowngrade: the profile is weaker than the last accepted profile or
	// the embedded baseline, and no confirmed --allow-downgrade was given
	// (invariants 1 and 12).
	ErrDowngrade = errors.New("policy: profile would downgrade cryptography")
	// ErrNotConfirmed: --allow-downgrade was given but the operator did not
	// confirm. Always returned together with ErrDowngrade.
	ErrNotConfirmed = errors.New("policy: downgrade not confirmed")
	// ErrAuditUnverified: the audit log that records accepted profiles could
	// not be read or failed verification. Nothing is accepted (fail closed).
	ErrAuditUnverified = errors.New("policy: audit log unverified")
	// ErrAuditWrite: the audit entry for an acceptance could not be written,
	// so the profile is not accepted.
	ErrAuditWrite = errors.New("policy: audit entry not written")
)
