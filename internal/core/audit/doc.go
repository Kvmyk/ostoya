// Package audit implements ostoya's append-only audit log.
//
// The log is a JSON Lines file. Each line is one Entry carrying a sequence
// number, the hex SHA-256 of the previous line and a hybrid Ed25519 +
// ML-DSA-65 signature (package signing, purpose "audit"). Verify detects
// modified, deleted, inserted and reordered entries.
//
// A hash chain alone cannot see entries cut from the end of the log, so the
// Writer also keeps a signed head checkpoint (purpose "audit-head") in a
// separate file, replaced atomically after every append. Verifying against
// the head detects tail truncation and replacement of the last entry.
//
// The Writer opens the log write-only with O_APPEND and offers only Append
// and Close; it refuses to extend a log that does not verify. Formats and
// limits are described in docs/adr/0002-signing-and-audit-format.md.
package audit
