# ADR 0002: Signing and audit log format

- Status: accepted
- Date: 2026-12-03
- Stage: C0
- Packages: `internal/core/signing`, `internal/core/audit`
- Related invariants (AGENTS.md): 2 (private keys never leave the host),
  5 (profiles valid only with a correct signature), 6 (append-only,
  signed audit log), 13 (fast channel limited to detection rules)

## Context

SPEC sections 8.8, 10 and 13 (C0) require hybrid Ed25519 + ML-DSA-65
signatures with an M-of-N threshold for profiles and content packs, and a
JSON Lines audit log in which every entry carries the SHA-256 of the
previous entry and a hybrid signature, such that `ostoya audit verify`
detects deleted, modified and reordered entries. Only Go standard library
crypto may be used.

## Decision

### Algorithms and libraries

- Ed25519: `crypto/ed25519` (pure Ed25519, RFC 8032).
- ML-DSA-65: `crypto/mldsa` (FIPS 204), hedged signing (`PrivateKey.Sign`
  with a nil random source; the package supplies its own randomness).
- Hashes: `crypto/sha256`. No other dependencies. `go.mod` has no `require`.

### Hybrid signature

A hybrid signature is valid only if **both** parts verify (AND, never OR).
A missing, truncated or extra-long part is an invalid signature.

Signed message, identical for both algorithms:

```
"ostoya/v1/" || purpose || 0x00 || payload
```

The ML-DSA context string (FIPS 204 `ctx`) is also `"ostoya/v1/" || purpose`.
`purpose` matches `[a-z0-9-]{1,64}`, so it never contains `0x00` and the
framing is unambiguous.

Purposes defined now:

| Purpose          | Signs                                   | Signers                   |
| ---------------- | --------------------------------------- | ------------------------- |
| `audit`          | audit log entries                       | local audit key           |
| `audit-head`     | audit head checkpoint                   | local audit key           |
| `profile-stable` | crypto policy profiles                  | maintainers (M of N)      |
| `content-stable` | stable-channel content packs            | maintainers (M of N)      |
| `content-fast`   | fast-channel content packs              | CI key only               |

A signature made for one purpose never verifies for another (tested).

### Key formats

- **Key ID**: lowercase hex of
  `SHA-256("ostoya/v1/key-id" || 0x00 || ed25519_pub(32) || mldsa65_pub(1952))`.
  64 characters. Public and safe to log.
- **Public key, binary**: `ed25519_pub(32) || mldsa65_pub(1952)` = 1984 bytes.
- **Public key, text**: `ostoya-hybrid-v1:` + standard base64 (padded) of
  the binary form. Intended for embedding in the binary.
- **Signature (JSON)**: `{"key_id": "<hex>", "ed25519": "<b64>", "mldsa65": "<b64>"}`;
  sizes 64 and 3309 bytes before base64.
- **Private key file** (decision B): `"ostoya-hybrid-key-v1\n"` (21 bytes),
  then the 32-byte Ed25519 seed, then the 32-byte ML-DSA-65 seed; exactly
  85 bytes. Created with `O_CREAT|O_EXCL` and mode `0600`; never
  overwritten. On load (Unix): opened with `O_NOFOLLOW`, must be a regular
  file, must have no permission bits beyond `0600` (no group, other,
  execute, setuid, setgid or sticky bits) and must be owned by the
  effective user; otherwise it is refused with `ErrKeyFilePermissions`.
  On Windows the permission and owner check is a no-op in a build-tagged
  file (`keyfile_windows.go`) so that developers can run tests; Windows ACL
  checking is future work. Other platforms refuse key files entirely.
  Encrypting the key at rest (systemd-creds, TPM) is future work: a
  passphrase would block unattended `ostoya run`.

### Threshold verification

`signing.NewVerifier(purpose, m, trusted)` copies the trusted keys and
rejects `m < 1`, `m > N`, an empty set, zero keys and duplicate keys.
`Verify(payload, sigs)`:

1. No (non-blank) signatures: `ErrUnsigned`. Never a warning.
2. Signatures whose key ID is not trusted are ignored and do not count.
3. A signature that names a trusted key but does not verify fails the
   whole check with `ErrBadSignature`, even if other signatures would meet
   the threshold (it indicates tampering).
4. Each trusted key counts at most once.
5. Fewer than M distinct valid trusted signers: `ErrThreshold`.

The default for C0 is 1 of 1.

### Trust roots (decision C)

- Maintainer public keys and the fast-channel CI public key are embedded
  in the ostoya binary and change only with a release.
- A `Verifier` receives keys and M only from its caller. There is no API in
  `signing` (and none may be added elsewhere) that loads trusted signers or
  M from a profile, a content pack or a configuration file; signed content
  therefore cannot widen its own trust set or lower the threshold.
- Separation of fast and stable channels is enforced twice: the stable
  verifiers are built only with maintainer keys, and the CI key signs only
  with purpose `content-fast`, which no stable verifier accepts.
- The audit verifier trusts only the local audit public key.

### Redaction of private keys (invariant 2)

`PrivateKey` keeps its secrets behind a pointer to a struct whose fields
are themselves pointers. `String`, `GoString`, `Format` (all verbs),
`MarshalJSON` and `MarshalText` return a `[REDACTED]` marker. The pointer
layout matters: `fmt`'s bad-verb path prints a pointer-to-struct at depth
0 with its fields, which leaked seeds in an earlier draft (caught by
`TestPrivateKeyIsRedacted`). Errors contain at most key IDs, lengths and
modes. Seeds are wiped from buffers after use on a best-effort basis (Go
gives no guarantee against copies).

### Audit log line (JSON Lines)

One JSON object per line, terminated by `\n`, at most 64 KiB without the
newline. Fields, in this exact order (shared with `schemas/audit-entry.json`):

```json
{"v":1,"seq":0,"time":"2026-12-03T11:00:00.001Z","actor":"ostoya","action":"apply.backup","target":"host-a","data":{"k":"v"},"prev":"<64 hex>","key_id":"<64 hex>","sig":{"ed25519":"<b64>","mldsa65":"<b64>"}}
```

- `v`: format version, `1`.
- `seq`: 0 for the first entry, then +1 per entry.
- `time`: UTC, RFC 3339 with nanoseconds trimmed (`time.RFC3339Nano`).
- `actor`, `action`: non-empty. `target`: may be empty. All valid UTF-8.
- `data`: object of string to string, `{}` when empty, never `null`.
- `prev`: lowercase hex SHA-256 of the previous line's bytes without its
  newline; 64 zeros for the first entry.
- `key_id`: ID of the signing key.
- `sig`: hybrid signature, purpose `audit`, over the JSON encoding of the
  entry **without** the `sig` field (so `key_id`, `prev` and `seq` are
  signed). Byte arrays are standard padded base64.

Encoding is canonical: `encoding/json` output of the Go struct (fixed field
order, map keys sorted, HTML characters escaped). Verify decodes strictly
(unknown fields rejected), then re-encodes and requires byte equality, so
whitespace changes, duplicate or case-variant keys, `data: null` and
trailing data are all rejected as `ErrMalformed`.

### Verification

`audit.Verify(ctx, r, trusted, head)` streams the log and, per line:

1. shape and canonical form (`ErrMalformed`; also unterminated last line,
   empty line, over-long line),
2. `seq` equals the line index (`ErrSequence`: deleted, reordered,
   duplicated or inserted entries),
3. `prev` equals the hash of the previous line (`ErrChain`: a modified
   previous line, including one re-signed by a key holder),
4. hybrid signature from a trusted key (`ErrSignature`).

Errors are `*VerifyError` with the 1-based line number; details never
include line content or key material. Verification stops at the first
failure.

### Head checkpoint (decision A)

The hash chain cannot see entries cut from the end of the log. After every
append the writer replaces a head file next to the log
(`HeadPathFor("audit.jsonl") == "audit.head"`):

```json
{"v":1,"seq":41,"hash":"<64 hex of line seq 41>","time":"...Z","key_id":"<64 hex>","sig":{"ed25519":"<b64>","mldsa65":"<b64>"}}
```

signed with purpose `audit-head` over the head without `sig`. It is written
to a temporary file in the same directory (mode 0600), fsynced, renamed
over the old head, and the directory is fsynced (Unix).

When a head is given, Verify additionally requires that the log contains
`seq` and that the line's hash equals `hash`; otherwise `ErrTruncated`
(log too short, emptied or removed) or `ErrHeadMismatch` (last entry
replaced). `VerifyFile` with a head path requires the head as soon as the
log has entries (`ErrHeadMissing`). Entries after the head's entry are
accepted and counted in `Result.BeyondHead`: a crash between the log write
and the head replacement leaves exactly one; `Open` then moves the head
forward.

### Writer

- `audit.Open` verifies the existing log and head with the key's public
  half and refuses to append to a log that fails verification, is shorter
  than its head, has entries but no head, or was removed while its head
  remains. A partial last line (crash mid-write) is also refused; recovery
  is a manual operator decision, reported by `ostoya audit verify`.
- The log is opened `O_WRONLY|O_APPEND|O_CREATE`, mode 0600. Each entry is
  one `write` of line + `\n`, followed by `fsync`, then the head update.
- The `Writer` API is only `Append` and `Close` (tested by reflection); it
  cannot seek, truncate or rewrite.
- After a failed write, sync or head update the writer stops (`ErrBroken`)
  until reopened, so the in-memory chain never diverges from the file.
- One writer per log. Concurrent use inside one process is serialised by a
  mutex; several processes appending to the same log are not supported.
- `Event.Data` must not carry secrets; the log is not a secret store.
  Tests check that the log and head never contain the key seeds.

## Known limits

- **A local root that holds the audit key can still rewrite both the log
  and the head** consistently. The chain and head detect accidental damage
  and tampering by anyone without the key, and make a key holder's
  rewrite require recomputing every later entry and the head. Protection
  against a compromised host needs off-host copies; optional export
  (syslog, webhook, SPEC section 10) comes in a later stage.
- Deleting the log **and** the head together looks like a fresh install to
  the writer. `ostoya init` and `ostoya run` should treat a missing log on
  an initialised installation as an incident (later stage).
- Key rotation for the audit key is not implemented; `Verify` already
  accepts several trusted keys, so old entries can be checked with the old
  public key after a rotation.

## Consequences

- Profiles and content packs (K2, R5) use `signing.NewVerifier` with keys
  embedded in the binary and the matching purpose.
- `ostoya audit verify` maps to `audit.VerifyFile` with the head path.
- `core/apply` writes one audit entry per deployment step (SPEC section 9)
  through `audit.Writer.Append`.
- Linters: no `//nolint` or `#nosec` annotations are used; gosec G304 is
  satisfied by cleaning paths at the open call.
