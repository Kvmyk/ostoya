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

## Wiring the scan command

- The TLS probe offers TLS 1.0 to 1.3 and, one at a time, `X25519`, `CurveP256`,
  `CurveP384`, `CurveP521`, `X25519MLKEM768`, `SecP256r1MLKEM768` and
  `SecP384r1MLKEM1024`. It now reports the Go CurveID names, like the plugins.
- The probe verifies certificates against the system roots; `SSL_CERT_FILE` adds
  private roots. A server with no successful handshake is a scan error. A trial
  that fails for a transient reason cannot be told apart from a rejection, so
  an offer can be missed. Groups Go cannot negotiate, such as `ffdhe2048`, are
  seen only by inspection when configured explicitly.
- `--inspect` runs every plugin that detects its service. One failing plugin
  does not hide the results of the others.
- The WireGuard plugin reports `<interface>:<public key>`. The command replaces
  this with the `SHA256:` hash of the raw public key, because reports refuse
  anything shaped like a WireGuard key. The interface name is not reported.
- The table lists the cipher suite names of Go and the common OpenSSL names used
  in nginx. Suites with SHA-1 MACs, RC4, 3DES or static RSA key exchange are
  level 0 (findings only).
- Pure ML-KEM and `ffdhe*` groups are deliberately unlisted: SPEC section 7
  gives them no level, so enabling one gives level 0 until a human decides.

## Expected levels in the lab

`cmd/ostoya/scan_integration_test.go` asserts these (K1 acceptance criterion).
"Weakest" is the weakest accepted key exchange.

| Container | Observed by | Level | Weakest | Why |
| --- | --- | --- | --- | --- |
| ssh-old (OpenSSH 9.2) | probe, inspection | 0 | 0 | The defaults include finite field `diffie-hellman-group*`, forbidden by SPEC section 7, although sntrup761 is offered too. |
| ssh-new (OpenSSH 10) | probe, inspection | 2 | 1 | ML-KEM and sntrup761 hybrids, with curve25519 and NIST curves still accepted; no finite field groups by default. SHA-1 MACs are findings only. |
| nginx-old (OpenSSL 3.0) | probe | 1 | 1 | No hybrid groups; only TLS 1.2 and 1.3, P-256 certificate. |
| nginx-new (OpenSSL 3.5) | probe | 2 | 1 | `X25519MLKEM768` by default, classical groups still accepted. |
| caddy (2.10) | probe | 2 | 1 | `X25519MLKEM768` by default, classical groups still accepted. |
| wg-a, wg-b | inspection | 1 | 1 | The tunnel has no preshared key. |

Inspecting the three TLS containers gives "not assessed", because no groups are
configured explicitly (ADR 0005), so a scan that includes it exits with status 1.
The Caddy container has no sudo, so inspecting its own SSH server fails as well.

The integration test needs the lab TLS certificates to carry their service names
as DNS SANs and to be trusted by the test runner (`SSL_CERT_FILE`), like the
probe's lab test.
