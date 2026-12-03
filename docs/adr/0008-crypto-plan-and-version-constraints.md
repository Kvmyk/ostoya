# ADR 0008: Crypto plans, managed files and version constraints

- Status: accepted
- Stage: K2

## Context

K2 requires `ostoya crypto plan` as a unified diff that respects version
constraints, and a correct plan for each lab crypto container (SPEC section
13). Section 9 says configuration goes to a separate file, never to the user's
files. The plugin interface of section 6 stays unchanged. The human approved
adding fields to `plan.Change`. The human also decided how a level is
reached: the **best** entry offered in each negotiated list (SSH key
exchanges, TLS groups) must reach `minimumLevel`. Level 1 fallbacks may
follow the hybrids. Level 0 is never written.

## Decisions

### Change and diff

`plan.Change` keeps `ID`, `HostID`, `Service` and `Desired` and adds:

- `Path`: the managed file, empty for changes without a file (WireGuard);
- `Exists`: whether the file existed at inspection;
- `Before`, `After`: the file contents, both renderings of the plugin template;
- `ProjectedLevel`: the level once `After` is in effect and every pending
  action is done;
- `PendingActions`: `{Kind, Detail}` obligations that the plan does not
  perform: `wireguard-psk`, `certificate`, `ssh-host-key`. Detail holds only
  fixed text, profile values and public algorithm names.

`Change.UnifiedDiff()` and `plan.Unified()` render a GNU-compatible unified
diff (3 lines of context, `@@ -l,s +l,s @@`, count omitted when 1) using the
standard library only. The algorithm is a line LCS, and ties prefer
deletions, so the output is deterministic. Inputs above 4 Mi table cells fall
back to one full-replacement hunk. Creation diffs from `/dev/null`, equal
content gives an empty diff, and a missing final newline is marked
`\ No newline at end of file`. Output was checked against GNU `diff -u`.

### Errors the CLI uses

- `plugins.ErrCannotReachLevel`, returned as `*plugins.LevelError{Service,
  Minimum, Reason}` (`errors.Is` / `errors.As`). Plan returns **no change**
  with it, never a weaker one. The reason lists why profile entries were
  dropped (for example `X25519MLKEM768 needs OpenSSL 3.5 or later`). It never
  contains host output.
- `plugins.ErrManagedFile`: the managed file is unsafe, foreign, unreadable
  or was not inspected, so it is never replaced.

### Managed files and include hooks

| Service | Path | Content | Host prerequisite |
| --- | --- | --- | --- |
| sshd | `/etc/ssh/sshd_config.d/50-ostoya.conf` | `KexAlgorithms` | `Include /etc/ssh/sshd_config.d/*.conf` before any `KexAlgorithms` (sshd keeps the first value) |
| nginx | `/etc/nginx/ostoya/tls.conf` | `ssl_protocols`, `ssl_ecdh_curve` | `include /etc/nginx/ostoya/*.conf;` in each TLS `server` block, which must not set those directives itself |
| Caddy | `/etc/caddy/ostoya/tls.caddy` | `protocols <min>`, `curves` | `import /etc/caddy/ostoya/*.caddy` inside each site's `tls { }` block |

Templates live in `internal/crypto/plugins/<name>/templates/`. Their first
line is a comment that names the sources and also ends up on the host. Each
list has a fixed vocabulary per plugin, independent of the level table, so a
table update cannot make Ostoya's own file unparseable. The lab configs carry
these hooks. `lab/nginx.conf` moved its `ssl_protocols` default to the
`http` block for the reason given above.

### Reading the managed file safely

`Inspect` reads the file with three fixed argument vectors: no shell, no
sudo, and no host data in any argument.

1. `stat -c '%n|%F|%u|%a|%s' -- / /etc ... <file>`: the file and every
   parent are checked without following symbolic links. Each must be owned
   by uid 0 and not writable by group or others. Parents must be
   directories, the file a regular file of at most 16 KiB. A missing path
   counts as absent only if every existing parent is searchable by others;
   otherwise it could be hidden from the inspection user, and the status is
   `unavailable`.
2. `grep -c -v -x -E -e <line pattern>... -- <file>` counts, **on the
   host**, the lines that match no template line. The patterns are POSIX ERE
   built from the template and vocabulary, with backslash escapes only
   before characters that POSIX defines as special. A file with any foreign
   line is reported `foreign` and is never read.
3. `head -c 16385 -- <file>` reads the file, and the controller checks it
   again: it must be exactly a rendering of the template.

The statuses are `absent`, `present`, `unsafe`, `foreign` and
`unavailable`. Only the first two allow a plan. A transport failure fails
Inspect; every other outcome is a status, so a K1 scan does not fail because
of K2 checks. `State.ManagedFile` and `State.Peers` are `json:"-"`, so they
stay out of reports. The checks were tested on Debian (coreutils) and Alpine
(busybox) in the lab.

### Projection and "never lower"

`internal/crypto/plugins/internal/planning` applies these rules to every
plugin:

- Each profile entry must be in the level table at level 1 or higher.
  Otherwise the profile is refused (LevelError), even when it is signed.
- Entries the installed software does not support are dropped, with a note.
- Entries weaker than the weakest entry currently offered in the same list
  are dropped, so a plan never widens a list downwards.
- The best remaining entry must reach `minimumLevel`.
- Categories outside the managed file are retained and judged by the level
  table. A forbidden retained setting makes the plan unreachable.
  Categories covered by a pending action (`cert-key`, and `ssh-hostkey` when
  a host-key action is pending) are left out, since K4 judges them.
- The projected level must be at least `minimumLevel` and at least the
  current level.

Profile names are mapped through the level table. Host keys are accepted
both as `ed25519` (SPEC example) and as `ssh-ed25519` (level table name).
Certificate `keyType` is copied verbatim into the pending action and the
whole `Desired` settings are copied too, so any future certificate fields,
such as a key size, reach K4 without a change here.

### Version constraints

| Service | Constraint | Source |
| --- | --- | --- |
| sshd | name listed by `ssh -Q kex` on the host **and** sshd version: curve25519-sha256 ≥ 7.4, sntrup761x25519-sha512@openssh.com ≥ 8.5, mlkem768x25519-sha256 and sntrup761x25519-sha512 ≥ 9.9 | https://www.openssh.org/releasenotes.html, https://www.openssh.org/pq.html |
| nginx | the running OpenSSL from `nginx -V`: ≥ 1.1.1 for TLS 1.3/X25519, ≥ 3.5 for X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024. nginx ≥ 1.11.0 for curve lists, ≥ 1.13.0 for TLSv1.3. Hybrids need TLSv1.3 in the profile. Other TLS libraries are refused. | https://openssl-library.org/news/openssl-3.5-notes/, https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/, https://nginx.org/en/docs/http/ngx_http_ssl_module.html |
| Caddy | x25519mlkem768 needs Caddy ≥ 2.10 and a Go version ≥ 1.24 from `caddy build-info`. An unknown Go version means no hybrid. Only TLS 1.2–1.3 ranges ending at 1.3. | https://github.com/caddyserver/caddy/blob/v2.10.2/modules/caddytls/values.go, https://go.dev/doc/go1.24#cryptotlspkgcryptotls, https://caddyserver.com/docs/caddyfile/directives/tls |

### Pending actions instead of changes

- **SSH host keys.** K2 does not restrict `HostKeyAlgorithms`. Clients, and
  Ostoya's own transport (`pinnedAlgorithms`), pin host keys by type, so
  dropping a type can lock them out. If sshd serves host key algorithms
  outside the profile, lacks one the profile requires, or offers a
  forbidden one, the plan carries an `ssh-host-key` action for K4. K4
  generates keys on the host and switches clients over in a coordinated
  way.
- **Certificates.** Inspection cannot see certificate lifetimes. If the
  profile sets certificate requirements, every TLS plan carries a
  `certificate` action with the required key type and lifetime and the
  current public key types, until K4 checks and reissues certificates.
- **WireGuard.** A PSK must exist on both ends of a peer at once, so each
  endpoint's plan is a change with no file and a `wireguard-psk` action. It
  names the peer count and rotation interval, never a key. An interface
  without peers is unreachable (there is nothing to protect). Rotation of an
  existing PSK is K4, because its age is not visible.

## Expected plans in the lab

These plans use the SPEC section 7 baseline profile (`minimumLevel` 2, TLS
`[TLSv1.3]` / `[X25519MLKEM768, X25519]`, SSH
`[mlkem768x25519-sha256, sntrup761x25519-sha512@openssh.com, curve25519-sha256]`,
host keys `[ssh-ed25519]`, WireGuard PSK required). They are checked by
`internal/crypto/plugins/lab_integration_test.go`. In each case the managed
file is absent, so the diff starts at `/dev/null`.

| Container | Plan | Projected level | Pending |
| --- | --- | --- | --- |
| ssh-old (OpenSSH 9.2) | `KexAlgorithms sntrup761x25519-sha512@openssh.com,curve25519-sha256` (no ML-KEM, diffie-hellman-group* dropped) | 2 | ssh-host-key (ECDSA and RSA also served) |
| ssh-new (OpenSSH 10.0) | `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256` | 2 | ssh-host-key |
| nginx-old (OpenSSL 3.0) | none: `LevelError`, "X25519MLKEM768 needs OpenSSL 3.5 or later" | – | – |
| nginx-new (OpenSSL 3.5) | `ssl_protocols TLSv1.3;` `ssl_ecdh_curve X25519MLKEM768:X25519;` | 2 | certificate |
| caddy (2.10.2, Go 1.25) | `protocols tls1.3` `curves x25519mlkem768 x25519` | 2 | certificate |
| wg-a, wg-b | no file | 2 | wireguard-psk on both ends |

The rendered files were checked once by hand in the lab with `sshd -t`,
`nginx -t` and `caddy validate` (alternate config paths under `/tmp`).
Automating that check is part of K3's validation step.

## Consequences

- K3 must re-check the managed file's status and content at apply time,
  because the file can change between plan and apply. It must also create
  the managed directory when it is absent, with mode 0755 and owner root.
- A host whose service configuration lacks the include hook gets a plan
  that would have no effect. K3's validation (`sshd -T` / probe after
  reload) must detect this. K2 reports the prerequisite here and in the
  `ManagedPath` docs.
- nginx negotiates the protocol before SNI, so the default server's
  `ssl_protocols` decides for a listen socket. The include belongs in every
  TLS server block.
