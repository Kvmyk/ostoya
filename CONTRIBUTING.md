# Contributing

Thank you for helping. ostoya changes security configuration on real servers,
so correctness matters more than speed.

## Before you start

- Read [SPEC.md](SPEC.md) and [AGENTS.md](AGENTS.md). The security invariants
  and prohibitions in AGENTS.md apply to every contributor, human or AI.
- Work follows the stages in SPEC section 13. A stage starts only when the
  previous one meets its acceptance criteria.

## Rules

- Code, comments, messages and documentation are in English.
- Every security invariant needs a test that fails when it is broken. Write
  that test before the code.
- Never weaken a check to make a test pass.
- No home-grown cryptography: only the Go standard library and
  `golang.org/x/crypto`.
- Tests never touch real hosts. Use the containers in `lab/` or fakes.
- Never build shell commands from untrusted data.
- Never commit secrets.
- Functions that touch a host take a `context.Context` and have timeouts.
- Wrap errors with context. No `panic` in production code.

## Dependencies and content

Prefer the standard library. For every new dependency explain why it is needed,
whether it is maintained, and that its license is compatible with MIT. Do not
copy rules or other content from external sources without checking the license;
record the result in an ADR and keep the source and license next to each rule.

## Checks

```sh
make lint
make test
make vuln
```

Integration tests use the lab: `make lab-up`, `make itest`, `make lab-down`.
See the [README](README.md) for requirements.

## Commits and pull requests

- Small commits with English
  [Conventional Commits](https://www.conventionalcommits.org/) messages
  (`feat:`, `fix:`, `test:`, `docs:`, ...).
- Record architecture decisions as ADRs in `docs/adr/NNNN-title.md`.
- Add a CHANGELOG entry for user-visible changes.

Security problems are reported privately, see [SECURITY.md](SECURITY.md).

By contributing you agree that your contribution is licensed under the
[MIT License](LICENSE).
