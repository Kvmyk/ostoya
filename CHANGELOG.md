# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Versions follow [Semantic Versioning](https://semver.org/). Before v1.0.0 each
finished stage from SPEC section 13 is one minor release; v1.0.0 follows R5.

## [Unreleased]

## [0.4.0] - 2026-12-04

Stage K3: transactional deployment.

### Added

- `ostoya crypto apply` command, which deploys the planned sshd, nginx and
  Caddy changes as one transaction: backup with checksum, dead man's switch
  armed before any write, validation, reload, a health check over a new
  connection while the first stays open, and the canary host first. Any
  failure rolls back every host; an unreachable host is left to its timer.
  Every step is recorded in the signed audit log.
- `ostoya confirm <apply-id>` and `ostoya rollback <apply-id>`, which read the
  apply from the signed audit log only.
- Exit status 5 (failed and rolled back) and 6 (rollback left to the host
  timer) for these commands.
- `ostoya-apply`, a fixed root helper installed on target hosts at
  `/usr/local/libexec/ostoya-apply`. It writes only the Ostoya-managed files,
  accepts only template content, keeps SHA-256 backups and runs the rollback
  timer with `systemd-run` or, without systemd, as a detached process
  (ADR 0010).
- Apply, Verify and Rollback in the sshd, nginx and Caddy plugins. Verify
  checks the negotiated key exchange or TLS group over a new connection.
- Transport: bounded standard input for commands and a keepalive check of SSH
  connections. Audit: `audit.Scan`, which passes each verified entry to a
  callback.
- Lab: the helper on all deployment targets, sudoers that allow writes only
  through it, and integration tests for the K3 acceptance criteria.
- `/release` Claude Code skill for documented, tagged releases.

## [0.3.0] - 2026-12-03

Stage K2: crypto policies and plan.

### Added

- Signed crypto profiles with strict validation and an M-of-N signature
  threshold. A missing or invalid signature rejects the profile.
- Monotonic profile acceptance: a profile that lowers the crypto level is
  rejected, and each accepted profile is recorded in the audit log.
- `profilesign` maintainer tool and `make profile-keygen` / `make profile-sign`
  targets that refuse private keys inside the repository.
- `ostoya crypto plan` command, which prints the planned sshd, nginx, Caddy
  and WireGuard changes as unified diffs of the Ostoya-managed files, checked
  against the level table and the installed software versions.

## [0.2.0] - 2026-12-03

Stage K1: crypto scan and reports.

### Added

- Crypto levels 0 to 3, assigned from the table in `policies/crypto-levels.json`
  (schema in `schemas/crypto-levels.json`). Unknown algorithms give level 0.
- Crypto scan reports as JSON, CycloneDX 1.6 CBOM and SARIF 2.1.0, which refuse
  input that looks like private key material.
- `ostoya crypto scan` command, which probes SSH and TLS services and inspects
  sshd, nginx, Caddy and WireGuard over SSH.

## [0.1.0] - 2026-12-03

Stage C0: core and skeleton.

### Added

- Go module and package skeleton from SPEC section 6.
- `ostoya` and `ostoya-trap` commands with `help` and `version`.
- Ed25519 + ML-DSA-65 signing and an append-only, hash-chained audit log in
  which every entry is signed.
- JSON Schemas for the core data types.
- Isolated Docker Compose lab.
- Makefile that runs the Go tools in a container, golangci-lint and gosec
  configuration, and a GitHub Actions CI workflow.
- MIT license, README, security policy and contributing guide.

[Unreleased]: https://github.com/Kvmyk/ostoya/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/Kvmyk/ostoya/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/Kvmyk/ostoya/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Kvmyk/ostoya/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/Kvmyk/ostoya/releases/tag/v0.1.0
