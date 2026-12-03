// Package policy loads, verifies and accepts crypto policy profiles
// (SPEC section 7, docs/adr/0007).
//
//   - Load verifies a signed envelope with an M-of-N profile-stable verifier
//     (DefaultVerifier: keys embedded in the binary), then strictly parses the
//     canonical payload and checks it against policies/crypto-levels.json.
//   - Accept enforces monotonicity against the last accepted profile, read
//     from the verified audit log, and the embedded baseline, and records the
//     acceptance (or a confirmed --allow-downgrade) as a signed audit entry.
//
// Every rejection wraps one of the package's sentinel errors; none is a
// warning.
package policy
