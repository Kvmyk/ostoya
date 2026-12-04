# ostoya

Adaptive cryptographic and attack defense for homelabs and small businesses.
The name `ostoya` is a working name.

> **Status: v0.4.0, stage K3 (transactional deployment) finished; next is D1.
> Not ready for production yet.** `ostoya crypto scan` and `ostoya crypto plan`
> change nothing on hosts. `ostoya crypto apply` changes hosts only through the
> root helper of ADR 0010, with automatic rollback. `ostoya-trap` only prints
> help and its version. Releases and changes are listed in
> [CHANGELOG.md](CHANGELOG.md); decisions in [docs/adr](docs/adr/README.md).

## Planned modules

| Module | Purpose |
| --- | --- |
| Crypto | Keep SSH, TLS and WireGuard cryptography in line with signed policy profiles, with safe rollout and rollback. |
| Defense | Detect and track attacks, including those run by AI agents, and respond within a safe scope. |
| Patching | Install security updates and apply temporary virtual patches. |
| Agent (optional, off by default) | A defending AI agent that acts only through a deterministic safety gate. |

The full specification is in [SPEC.md](SPEC.md) (currently in Polish). Stages
and their acceptance criteria are in section 13.

## Crypto scan

```sh
ostoya crypto scan --target ssh=server.example --target tls=web.example:443 \
  --inspect ostoya@server.example --identity ./id_ostoya --known-hosts ./known_hosts \
  --format cbom --out report.cbom.json
```

`--target tls=` verifies certificates against the system roots; set
`SSL_CERT_FILE` to trust a private one. `--inspect` needs the host key in the
known hosts file and the sudo rules of
[ADR 0005](docs/adr/0005-transport-and-host-inspection.md).

`--format` is `json` (default), `cbom` (CycloneDX 1.6) or `sarif` (2.1.0).
`--inspect` logs in as a dedicated unprivileged user; root login is refused. The
exit status is 0 if everything was assessed, 1 if something could not be scanned
or written, and 2 on a usage error.

Levels: 3 strengthened hybrid, 2 hybrid (target), 1 classical, 0 forbidden or
unknown. A service gets level 0 if any enabled protocol, key exchange or key is
forbidden or unknown, and otherwise the level of its best key exchange. Reports
also show the weakest accepted level. See
[ADR 0006](docs/adr/0006-crypto-levels-and-reports.md).

## Crypto plan

```sh
ostoya crypto plan --profile baseline.profile.json \
  --inspect ostoya@server.example --identity ./id_ostoya --known-hosts ./known_hosts \
  --audit-log ./audit.jsonl --audit-key ./audit.key
```

Standard output holds only unified diffs of the files ostoya would write, with
the host in each label. Pending actions (SSH host keys, certificates, WireGuard
preshared keys) and problems go to standard error. Nothing on the hosts changes.
The files take effect only with the include hooks of
[ADR 0008](docs/adr/0008-crypto-plan-and-version-constraints.md).

The profile is verified first, then compared with the last accepted one and
recorded in the audit log. Hosts are contacted only after that. The audit head
is kept next to the log unless `--audit-head` names another file. Until
`ostoya init` exists, an audit key can be created with
`go run ./tools/profilesign keygen -key <path>`; use a different key than for
signing profiles.

`--allow-downgrade` accepts a weaker profile only if standard input and error are
a terminal and you type `name@version`.

| Status | Meaning |
| --- | --- |
| 0 | Planned. |
| 1 | A file, the audit log or a host failed, or a service could not be planned. |
| 2 | Usage error. |
| 3 | The profile was rejected, or a downgrade was not confirmed. Nothing is written to standard output. |
| 4 | A service cannot reach the minimum level of the profile. |

## Crypto apply, confirm and rollback

```sh
ostoya crypto apply --profile baseline.profile.json \
  --host ostoya@ssh-new --host ostoya@nginx-new --canary ssh-new \
  --identity ./id_ostoya --known-hosts ./known_hosts \
  --audit-log ./audit.jsonl --audit-key ./audit.key
ostoya confirm <apply-id> --identity ./id_ostoya --known-hosts ./known_hosts \
  --audit-log ./audit.jsonl --audit-key ./audit.key
```

`crypto apply` plans exactly like `crypto plan` and prints the diff. It applies
nothing unless every host was inspected and every service planned cleanly, and
it asks you to type `yes` unless you pass `--yes`. Each host then goes through
one transaction: backup with checksum, the dead man's switch armed on the host
(default 5 minutes, `--rollback-after`), the managed file written, validated
(`sshd -t`, `nginx -t`, `caddy validate`) and reloaded. Then comes a health
check over a new connection while the first connection stays open. The canary
host (`--canary`, default the first `--host`) goes first and alone. Any failure
rolls back every host. If a host cannot be reached, its timer restores the
backup at the deadline.

On success the changes are live and armed. Standard output ends with
`apply-id: <id>`. Run `ostoya confirm <id>` before the deadline to keep them, or
`ostoya rollback <id>` to restore the backups. Both commands read the apply
only from the signed audit log. Every step is an audit entry with ids,
checksums and the deadline, never file content. Targets need the root helper
and its single sudo rule (ADR 0010). For nginx and Caddy, `--tls-address` and
`--server-name` set where the TLS health check connects. See
[ADR 0011](docs/adr/0011-transactional-apply-engine.md).

| Status | Meaning |
| --- | --- |
| 0 | Applied and armed (apply), or done (confirm, rollback). |
| 1 | Failed with no host changed, or a file or the audit log failed. |
| 2 | Usage error. |
| 3 | The profile was rejected (apply). |
| 4 | A service cannot reach the minimum level (apply). |
| 5 | Failed, and every host was rolled back automatically. |
| 6 | Failed, and the rollback is left to the timer on a host that cannot be reached. |

## Crypto profiles

A crypto profile states the target cryptography: TLS protocols and groups, SSH
key exchanges and host keys, WireGuard preshared keys and certificate keys.
Algorithm names are those of `policies/crypto-levels.json`. ostoya uses a
profile only if:

- it is signed by at least M of the maintainer keys embedded in the binary,
- it lists no level-0 or unknown algorithm, and its best SSH key exchange and
  TLS group reach `minimumLevel`,
- it is not weaker or older than the last accepted profile or the embedded
  baseline.

A weaker profile needs `--allow-downgrade`, typing `name@version` to confirm,
and a signed audit entry. Accepted profiles are recorded in the audit log. See
[ADR 0007](docs/adr/0007-crypto-profiles-signatures-monotonicity.md).

No maintainer key exists yet. `policies/trust/profile-stable.keys` is empty, so
this build rejects every profile with `ErrNoTrustedKeys`.

### Signing crypto profiles (maintainers)

Keep the private key outside the repository, on a machine you trust (ideally
offline). The tools refuse key paths inside a git work tree.

1. Generate a key. The directory must already exist. The file is created with
   mode 0600 and is never overwritten:

   ```sh
   make profile-keygen KEY=$HOME/ostoya-keys/profile-stable.key
   ```

   This prints the key ID and the public key (`ostoya-hybrid-v1:...`). Run
   `go run ./tools/profilesign pubkey -key <path>` to print them again.
2. Add the public key line to `policies/trust/profile-stable.keys` and commit it
   in a reviewed pull request. With N keys, M is the `Threshold` constant in
   `internal/core/policy/trust.go` (1 for now). Keys and M change only with a
   release.
3. Edit the source profile (`policies/baseline-2026.json`), raise
   `metadata.version`, and sign it into the embedded baseline:

   ```sh
   make profile-sign KEY=$HOME/ostoya-keys/profile-stable.key \
     IN=policies/baseline-2026.json OUT=policies/profiles/baseline.profile.json
   ```

   For M of N, each further maintainer reviews the same source and adds a
   signature with `ADD=1`. The tool refuses to sign a profile that ostoya would
   reject, and refuses `ADD=1` if the source differs from the signed payload.
4. Commit the envelope. Once a baseline is embedded, no profile below it can be
   accepted without `--allow-downgrade`.

## Development

Requirements: Docker with Compose, `make` and `bash`. A local Go installation
is not needed: Go targets run in the `golang:1.27` image.

| Command | What it does |
| --- | --- |
| `make test` | Unit tests with the race detector |
| `make lint` | golangci-lint and gosec |
| `make sec` | gosec only |
| `make vuln` | govulncheck (downloads the Go vulnerability database) |
| `make lab-up` | Start the test lab and run its smoke checks |
| `make itest` | Lab smoke checks and integration tests (needs a running lab) |
| `make lab-down` | Stop the lab and remove its volumes |

Without `make` on the host, run it inside the container (Go targets only):

```sh
docker run --rm -v "$PWD:/src" -w /src golang:1.27 make test
```

With a local Go 1.27 toolchain, add `DOCKER=0`.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
