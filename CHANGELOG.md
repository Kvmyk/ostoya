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
- `ostoya crypto scan` command. The network probe and the SSH inspection are
  not connected to it yet, so every target is reported as not scanned.
- MIT license, README, security policy and contributing guide.
