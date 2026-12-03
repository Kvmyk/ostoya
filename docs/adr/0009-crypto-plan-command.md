# ADR 0009: The crypto plan command

- Status: accepted
- Date: 2026-12-03
- Stage: K2
- Related invariants (AGENTS.md): 1, 5, 6, 12

## Context

SPEC sections 11 and 13 (K2) require `ostoya crypto plan`. ADR 0007 defines
profiles, trust roots, monotonicity and the downgrade path.

## Decisions

- Order: parse flags, get the verifier, read and verify the profile, load the
  audit key, `policy.Accept`, and only then contact hosts. A refused profile
  causes no connection.
- Planning therefore records the profile as accepted, even if a host later
  fails. `--audit-log` and `--audit-key` are always required, because the
  accepted profile lives in the audit log.
- Trust roots are not configurable. Tests replace `planDeps.verifier` with a
  verifier for keys generated at test time.
- `--allow-downgrade` confirms through standard input and error, which must both
  be terminals. There is no `--yes`.
- Exit status: 0 planned, 1 a file, the audit log or a host failed, 2 usage
  error, 3 profile rejected or downgrade not confirmed (standard output empty),
  4 a service cannot reach the minimum level. If a host failed and a service
  cannot reach the level, the status is 1. Audit failures are 1: the profile is
  not accepted, but nothing is wrong with the profile itself.
- Each inspected service is planned by its plugin from the state as inspected
  (docs/adr/0008). One service that fails does not hide the others.
- The command does not trust the plugin's projected level. It reads the planned
  file itself, classifies the result with the level table and requires: at least
  `minimumLevel`, no lower level and no weaker accepted key exchange than now,
  only the service's managed file and its own pending actions. A change that
  fails is withheld and counts as a failure (status 1). Categories covered by a
  pending action are left out, as in ADR 0008.
- Standard output holds only unified diffs. Their labels name the host
  (`b/host:port/etc/...`), because several hosts share the same paths. A diff
  with unprintable text or anything that looks like key material is withheld.
  Pending actions and problems go to standard error through
  `report.SanitizeMessage`.
- A confirmed downgrade accepts the profile, but plugins still never plan to
  lower a host: such a service ends with status 4.

## Tests and the embedded baseline

Command tests inject `planDeps` (verifier, confirmation, inspector, planner)
and sign the profiles in `cmd/ostoya/testdata` with keys generated during the
test. They use no setter of the policy package: `policy.SetBaseline` is in a
`_test.go` file of that package, so neither the binary nor other packages can
reach it. `policy.Accept` verifies an embedded baseline with the candidate's
verifier. Once maintainers embed one, test keys can no longer be accepted, and
the command tests stop with a message that points here. A way out must be a
dependency that only tests inject, never a switch that production code can use
to drop the baseline. It is not needed while no baseline exists.

## Known limits

- ADR 0007 caps the WireGuard requirement of a level-3 profile at the level of
  a preshared key (2), but the WireGuard plugin reports such a service as unable
  to reach level 3. The command follows the plugin, which fails closed. This
  needs a decision.
- A planned file has no effect on a host that lacks the include hook of
  ADR 0008. K2 cannot detect that.

## Dependency: golang.org/x/term v0.48.0

- Why: `--allow-downgrade` must be confirmed on a terminal. The standard library
  cannot tell a terminal from another character device such as `/dev/null`, and
  doing it by hand needs platform specific system calls. It contains no
  cryptography, so the rule that limits cryptography to the standard library and
  `golang.org/x/crypto` is not affected.
- Maintenance: maintained by the Go team as part of the Go project;
  `golang.org/x/crypto`, which ostoya already uses, depends on it. v0.48.0 was
  released on 2026-11-09.
  `make vuln` checks it with the other modules.
- Licence: BSD-3-Clause, compatible with MIT. Redistribution keeps its copyright
  notice.
- It depends only on `golang.org/x/sys`, which was already required.
