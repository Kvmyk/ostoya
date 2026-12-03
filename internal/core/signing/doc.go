// Package signing implements ostoya's hybrid signatures: every signature is a
// pair of Ed25519 and ML-DSA-65 (FIPS 204) signatures over the same
// domain-separated message, and it is valid only if both verify.
//
// Each signature is bound to a purpose (for example "audit" or
// "content-stable"). A signature made for one purpose never verifies for
// another, which keeps keys of different trust levels (such as the fast
// channel CI key and the maintainer keys) from standing in for each other.
//
// A Verifier checks an M-of-N threshold over a fixed set of trusted public
// keys. The trusted keys and M always come from the caller (keys embedded in
// the binary or the local audit key); this package has no API that reads
// them from a profile, a content pack or a configuration file.
//
// Only the Go standard library is used: crypto/ed25519, crypto/mldsa and
// crypto/sha256. Private keys never leave the process through this package:
// they are redacted in fmt output, JSON and text encodings, and are never
// placed in error messages. The wire formats are described in
// docs/adr/0002-signing-and-audit-format.md.
package signing
