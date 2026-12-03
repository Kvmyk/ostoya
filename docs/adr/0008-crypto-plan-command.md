# ADR 0008: The crypto plan command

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
- Rendering the changes is a separate step behind `plannerFunc`. Until it is
  connected, the command fails after inspection.

## Dependency: golang.org/x/term v0.48.0

- Why: the standard library cannot tell a terminal from another character
  device such as `/dev/null`. The confirmation must require a terminal.
- Maintenance: the Go team maintains it.
- Licence: BSD-3-Clause, compatible with MIT.
- It depends only on `golang.org/x/sys`, which is already required.
