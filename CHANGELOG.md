# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The project has no release yet.

## [Unreleased]

### Added

- Go module and package skeleton from SPEC section 6.
- `ostoya` and `ostoya-trap` commands with `help` and `version`.
- Makefile that runs the Go tools in a container, golangci-lint and gosec
  configuration, and a GitHub Actions CI workflow.
- Crypto levels 0 to 3, assigned from the table in `policies/crypto-levels.json`
  (schema in `schemas/crypto-levels.json`). Unknown algorithms give level 0.
- Crypto scan reports as JSON, CycloneDX 1.6 CBOM and SARIF 2.1.0, which refuse
  input that looks like private key material.
- `ostoya crypto scan` command, which probes SSH and TLS services and inspects
  sshd, nginx, Caddy and WireGuard over SSH.
- MIT license, README, security policy and contributing guide.
- `ostoya crypto apply` command (K3), which deploys the planned sshd, nginx and
  Caddy changes as one transaction: backup with checksum, dead man's switch
  armed before any write, validation, reload, a health check over a new
  connection while the first stays open, and the canary host first. Any
  failure rolls back every host; an unreachable host is left to its timer.
  Every step is recorded in the signed audit log.
- `ostoya confirm <apply-id>` and `ostoya rollback <apply-id>`, which read the
  apply from the signed audit log only.
- Exit status 5 (failed and rolled back) and 6 (rollback left to the host
  timer) for these commands.
- Transport: bounded standard input for commands and a keepalive check of SSH
  connections. Audit: `audit.Scan`, which passes each verified entry to a
  callback.
