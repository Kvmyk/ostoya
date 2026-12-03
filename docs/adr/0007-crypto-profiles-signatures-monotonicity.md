# ADR 0007: Crypto profiles, signatures and monotonicity

- Status: accepted
- Date: 2026-12-03
- Stage: K2
- Packages: `internal/core/policy`, `policies`, `tools/profilesign`
- Related invariants (AGENTS.md): 1 (never downgrade automatically),
  3 (audit of every step), 5 (profiles only with a valid signature),
  12 (profiles must not silently disable or downgrade)

## Context

SPEC section 7 requires signed crypto profiles with an M-of-N threshold
(1 of 1 at the start, 2 of 3 later), a list of official sources in every
profile, monotonicity (a new version never lowers the level), and manual
downgrades only with `--allow-downgrade` and an audit entry. ADR 0002 defined
hybrid signatures, the `profile-stable` purpose and `signing.Verifier`.
ADR 0006 defined the level table and chose JSON for it.

## Decisions

### Format: JSON, strict and canonical

Profiles are JSON, like the level table (ADR 0006). This deviates from the
"YAML" in SPEC section 5 so that no YAML dependency is needed and only the
standard library parses signed data. `schemas/crypto-profile.json` describes
the document. Checks that need the level table are done in code.

Parsing is strict. Duplicate keys, unknown fields, keys that match a field only
case-insensitively (which `encoding/json` would accept) and trailing data are
all rejected. The **signed payload must be exactly the `encoding/json` encoding
of `policy.Profile`** (byte equality), so every reader interprets the signed
bytes the same way. `policy.Canonicalize` turns an edited document into this
form. The payload is at most 16 KiB, so a whole profile fits in one audit
entry.

### Names aligned with the level table

Profile entries are level table names: `ssh.hostKeys` uses `ssh-ed25519` (not
`ed25519`), and certificates use `keyType` (`rsa`, `ecdsa`, `ed25519`) plus
`keyBits`. `keyBits` is required exactly for the types the table sizes (rsa,
ecdsa) and must be omitted otherwise. Every entry must exist in the table under
its category (`tls-proto`, `tls-group`, `ssh-kex`, `ssh-hostkey`, `cert-key`).
Unknown names, ignored protocol markers and names with `:` are rejected. The
schema's `minimumLevel` minimum is now 1.

### Level rules (human decision, Q1)

- No entry may be level 0, also not with `--allow-downgrade`.
- `minimumLevel` (1 to 3) means: the **best** entry of `ssh.kex` and of
  `tls.groups` must reach it. Level-1 fallbacks may be listed (the SPEC section
  7 example lists X25519 and curve25519-sha256 at minimumLevel 2).
- WireGuard has no key exchange choice. Its level comes from the preshared key
  (ADR 0006: `wg-psk:absent` 1, `wg-psk:present` 2). A profile with
  `requirePSK: false` is rejected when `minimumLevel` is 2 or more. The
  requirement is capped at the `wg-psk:present` level, so a level-3 profile
  needs `requirePSK: true`.

### Signed envelope: one file, verify then parse

```json
{"v":1,"payload":"<base64 of the canonical profile>","signatures":[{"key_id":"<hex>","ed25519":"<b64>","mldsa65":"<b64>"}]}
```

There is no detached signature: the bytes that are signed and the bytes that
are parsed cannot diverge. `policy.Load(envelope, verifier)` works in this
order:

1. Verifier check: it must be a `profile-stable` verifier, else
   `ErrNoTrustedKeys`.
2. Envelope check: at most 1 MiB, strict decoding, `v` 1, payload 1 to
   16 KiB, else `ErrInvalid`.
3. Signature check with `signing.Verifier.Verify` (M of N, unknown keys
   ignored, any bad trusted signature fails), else `ErrSignature`, which also
   wraps the `signing` sentinel.
4. Only then is the payload parsed and validated, else `ErrInvalid`.

The result is a `policy.Verified` value with unexported fields: only `Load` can
create one, so `Accept` and the planner never receive an unverified profile.

### Trust roots (human decision, Q2)

- Maintainer public keys come from `policies/trust/profile-stable.keys`, which
  is embedded in the binary: one `ostoya-hybrid-v1:` key per line, `#`
  comments allowed. M is the Go constant `policy.Threshold` (1). Both change
  only with a release.
- `policy.DefaultVerifier()` is the only production constructor. No flag,
  environment variable, configuration file or signed content can add keys or
  lower M. Tests build their own `signing.Verifier` from keys generated at test
  time, so no test private key is committed.
- **No maintainer key exists yet.** The keys file lists none, and
  `DefaultVerifier` returns `ErrNoTrustedKeys`, so this build rejects every
  profile. K2 behaviour is proven with test-signed profiles.

### Baseline floor (optional)

`policies/profiles/baseline.profile.json`, once signed, is embedded and acts as
a floor: a profile weaker or older than the baseline counts as a downgrade even
when no local state exists. The baseline is verified with the same verifier as
the candidate profile. A shipped baseline that fails verification makes
`Accept` fail; it is never treated as "no baseline". No baseline is shipped
yet. `policies/baseline-2026.json` is its unsigned source and is tested to pass
every check.

### Monotonicity (invariants 1 and 12)

A candidate profile is compared with the last accepted profile, **across all
profile names**, and with the baseline. An identical payload (same SHA-256)
causes no violation. Otherwise each of these is a violation:

- `metadata.version` older (a replay), or equal with different content;
- `minimumLevel` lower;
- for `ssh.kex`, `tls.groups`, `ssh.hostKeys`, `tls.protocols` and the
  certificate key: a lower weakest level (a weaker entry was added) or a lower
  best level (the best entry was removed);
- a TLS protocol added;
- `requirePSK` changed from true to false, or longer `pskRotationDays`;
- longer `maxLifetimeDays`, or fewer `keyBits` for the same key type.

Levels are judged with the current level table. An entry of an old profile that
the table no longer knows counts as level 0. This can only make the old profile
look weaker, so it never blocks a stricter profile.

### State: the audit log (human decision, Q3)

`policy.Accept(ctx, verified, AuditLog{Path, HeadPath, Key}, AcceptOptions)`
works in these steps:

1. It opens the audit writer. `audit.Open` verifies the log and head, and any
   failure is `ErrAuditUnverified`.
2. It reads the state: it verifies the log once more with the head and keeps
   the last `policy.accept` or `policy.downgrade` entry **from the same bytes
   it verified** (single streaming pass).
3. It compares the candidate (above).
4. If the profile is not weaker, it appends `policy.accept`.

The entry data holds `name`, `version`, `digest`, `minimumLevel`, the whole
canonical `profile` in base64, and `previous*` fields. Entries that are
inconsistent (digest, name, version or level do not match the embedded profile)
make the state unverified. If the audit log does not verify (modified, head
missing, log removed while its head remains, wrong key), Accept **fails
closed**. Re-accepting the current profile writes nothing (`Unchanged`).

### `--allow-downgrade` (human decision, Q4: at plan time)

Without `AllowDowngrade`, a violation returns `ErrDowngrade` with the list of
violations, and nothing is written. With it:

1. A `Confirm(prompt)` callback is required. The prompt lists the violations
   and asks for `name@version`. Anything else, an error, or a missing callback
   gives `ErrDowngrade` + `ErrNotConfirmed`. The CLI supplies a TTY prompt.
2. A `policy.downgrade` entry with `violations` is appended and fsynced
   **before** Accept reports success. If the append fails, the result is
   `ErrAuditWrite` and the downgrade is refused.

A confirmed downgrade stays confirmed: re-running the same profile is
`Unchanged` and does not prompt again, even if it is below the baseline. A
signature and the level-0 ban still apply, because the candidate is a
`Verified`.

### Maintainer tool

`tools/profilesign` (standard library and `internal/core/signing` only) has
three commands: `keygen` creates a key file with `signing.WriteKeyFile`
(0600, never overwritten), `pubkey` prints the key line, and `sign` writes an
envelope (`-add` adds a signature for M of N). It refuses key paths inside any
git work tree, or inside the repository of the current directory, after
resolving symlinks. It signs only profiles that `Canonicalize` accepts, and
refuses `-add` when the source differs from the payload. The Makefile targets
`profile-keygen` and `profile-sign` check the paths again on the host. In
Docker they mount only the key's directory (read-only for signing) and run as
the calling user.

## Consequences

- The CLI calls `DefaultVerifier`, then `Load` and `Accept`, before planning.
  For the default profile it calls `LoadBaseline`. `--allow-downgrade` maps to
  `AcceptOptions.AllowDowngrade` with a TTY `Confirm`.
- Plugins receive `Verified.Profile()` (a copy). Their `Plan` must still check
  what the host's software supports (version constraints).
- `ostoya crypto plan` refuses everything until a maintainer key is added. This
  is intended (invariant 5 has no exception).
- The level table version is not recorded with an acceptance. A table release
  that re-levels algorithms is applied to both old and new profiles.

## Known limits

- One process writes the audit log at a time (ADR 0002). Two concurrent
  `Accept` calls on the same log are not supported.
- Deleting both the log and the head looks like a fresh install (ADR 0002).
  The embedded baseline is then the only floor. Before a baseline is shipped,
  that means no floor.
- A local root holding the audit key can write a forged `policy.accept` entry.
  Off-host audit export (later stage) and the embedded baseline limit this.
- If the entry is fsynced but the head update fails, Accept returns
  `ErrAuditWrite`, but the entry is in the log. The next run treats that
  profile as accepted. The audit record is authoritative.
