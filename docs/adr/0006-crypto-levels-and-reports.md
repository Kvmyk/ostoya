# ADR 0006: Crypto levels and scan reports

- Status: accepted
- Stage: K1

## Context

SPEC section 7 defines levels 0 to 3 and requires that levels and algorithm
lists come from a file, not from code. SPEC section 13 (K1) requires JSON,
CycloneDX 1.6 CBOM and SARIF 2.1.0 reports. SPEC does not say how mixed offers
add up, nor how ciphers, MACs and WireGuard are levelled.

## Decisions

### Inventory entries

`inventory.State.Algorithms` and `SupportedAlgorithms` hold
`category:name[:bits]` strings. Categories: `ssh-kex`, `ssh-cipher`, `ssh-mac`,
`ssh-hostkey`, `tls-proto`, `tls-group` (Go or IANA names), `tls-cipher`,
`cert-key`, `wg-psk` (`present` or `absent`). Only the classifier sets `Level`.

### Level table

`policies/crypto-levels.json` assigns the levels and
`schemas/crypto-levels.json` describes it. Both are embedded in the binary. The
format is JSON because the standard library parses it, so no YAML dependency is
needed. The loader rejects unknown fields, duplicates and invalid levels; the
schema is checked in tests. The table changes only with a release. Signed
profiles and monotonicity are stage K2.

### Classification

Decided by the user:

- A service is at level 0 if any enabled algorithm that affects the level is
  forbidden or unknown.
- Otherwise its level is that of the best enabled key exchange or TLS group.
  The report also gives the weakest accepted level.
- Ciphers and MACs, including SHA-1 MACs, are findings only (SARIF warnings).
- WireGuard without a preshared key is level 1; with one on every peer, 2.

Follow-on rules: protocols, host keys and certificate keys can force level 0 but
never raise a level. RSA below 2048 bits and ECDSA below 256 bits are level 0. A
certificate key of those types without a size is unknown. An SSH RSA host key
algorithm without a size is accepted, because the algorithm list does not carry
it. Protocol markers such as `kex-strict-s-v00@openssh.com` are ignored.
`SupportedAlgorithms` never affects a level. A service without any key exchange
information is "not assessed": level 0, listed as a scan error.

Finite field `diffie-hellman-group*` is level 0, as SPEC section 7 says. Server
defaults of OpenSSH 9.2 include such groups, so a stock installation of that
version is expected to be level 0.

### Private keys

Reports are built only by `report.New`, which copies a fixed set of fields.
Fingerprints must have the form `SHA256:<43 base64 characters>`. Input that looks
like private key material (PEM or OpenSSH markers, a base64 value shaped like a
WireGuard key, long mixed base64 runs) rejects the whole report without echoing
the value. Error messages from remote systems are reduced to one bounded line,
or withheld. The detection is a second line of defense and cannot recognise
every encoding: probes and inspections must not collect private keys at all.

### Report formats

In the CBOM each service is an `application` component that depends on
`cryptographic-asset` components for the algorithms, protocols and public key
fingerprints it enables. SARIF uses logical locations, since findings concern
hosts and not source files. Report files are written atomically with mode 0600.

### Vendored schemas and licenses

Unmodified copies live in `internal/core/report/testdata` with source URLs and
checksums. They are test data and are not part of the binaries.

- CycloneDX 1.6 (`bom-1.6`, `spdx`, `jsf-0.82`): the specification repository is
  Apache-2.0, compatible with this MIT project. The license text is included.
- SARIF 2.1.0: the OASIS `sarif-spec` repository is not under an OSI license. It
  is governed by the OASIS IPR policy (RF on RAND terms mode). The file keeps its
  original content, the repository license page is stored next to it, and the
  schema is used only to validate our output in tests. Review this again before
  the first release (R5).

No new Go module is added. `santhosh-tekuri/jsonschema` stays test-only
(ADR 0001).

## Open

Connecting the command to the probe and the SSH inspection, and the lab
integration test with the K1 acceptance check, follow after those parts are
merged.
