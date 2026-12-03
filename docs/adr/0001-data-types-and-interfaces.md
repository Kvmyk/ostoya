# 0001. C0 interfaces and serialized records

## Decision

Keep the four interfaces in the packages that consume implementations. Crypto plugins accept a configured transport.Host and inspect an inventory.State containing public fingerprints, algorithm names and capability information. policy.Profile mirrors the section 7 document. plan.Change identifies the host and service and carries typed desired settings. apply.Applied identifies the transaction, host-local backup, checksum and rollback deadline. Its backup reference is opaque to the controller. Key generation and backup contents stay on the target. Host operations receive a context and callers must supply deadlines.

A collector sends event.Event values. Source and HTTP details are optional, ports use uint16, IPs use netip.Addr, and timestamps use time.Time. The incident store assigns event IDs when ingesting events. A detector returns detections carrying rule provenance, confidence and technique IDs. An incident keeps related event and detection IDs in chronological order, plus IDs of proposed and applied responses. A responder proposes actions independently of execution. Execution goes through core/apply. Temporary actions require a future expiry and the execution gate checks the allowlist, limits and authorization.

## Wire formats and authority

Use JSON Schema Draft 2020-12 with closed objects and explicit string dictionaries for labels and audit data. The profile and defense fixtures transcribe the YAML examples in SPEC sections 7 and 8.2 into JSON. The event fixture exercises the fields listed in section 8.1. The audit entry and head fixtures are synthetic examples of the wire format agreed for ADR 0002. Their signature fields exercise encoding only. Signing and audit verification own cryptographic validity, chain continuity and checkpoint trust.

Policies and content documents are signed payloads with detached verification. Maintainer and fast CI public keys are embedded in the binary and change only with a release. The binary controls the signature quorum. Payloads cannot supply signers, keys or quorum overrides. The section 8.2 example omits the channel and belongs to stable. The verifier must bind the channel to the authenticated signing role and reject a CI-signed pack with an absent or non-fast channel.

A fast pack can contain only new experimental Sigma rule references and additive ATT&CK/ATLAS mappings. The schema limits its vocabulary. The installer must compare paths and mappings with installed state to reject replacements, verify referenced content is covered by the signature and preserve experimental provenance through detection. Automatic responses require trusted eligibility established outside the pack.

Each JSON Lines audit entry carries a zero-based sequence, UTC RFC3339Nano time, previous digest, key identifier and both signatures. The genesis previous digest is 64 zeros. The separately signed head binds a sequence and entry hash to a checkpoint. Encoding checks alone cannot detect removal of a valid suffix without an independently trusted head.

## Test dependency

Go's standard library handles JSON encoding but has no JSON Schema evaluator. Tests compile the local schemas with format assertions using github.com/santhosh-tekuri/jsonschema/v6 v6.0.3. Production packages do not import the validator. The Go module proxy reported v6.0.3 as the latest release, dated 2026-06-28, and the module ships its upstream test suite. Its distributed LICENSE is Apache-2.0, compatible with use as a test dependency in this MIT project. Upstream license and notice obligations apply on redistribution. The indirect golang.org/x/text dependency provides text processing under the Go BSD-3-Clause license.
