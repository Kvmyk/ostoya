# ADR 0003: Tooling, CI and Docker-based make

- Status: accepted
- Stage: C0

## Context

SPEC section 13 (C0) requires CI with `go test -race`, `golangci-lint`,
`govulncheck` and `gosec`. Developer hosts may have only Docker.

## Decisions

### Make runs Go in a container

Go targets run in `golang:1.27` unless make already runs in a container
(`/.dockerenv` exists) or `DOCKER=0` is set. Module and build caches live in
the named volumes `ostoya-gomod` and `ostoya-gocache`. Lab targets always call
the Docker CLI of the current machine, using `lab/compose.yaml` and the host
script `lab/smoke.sh`.

`make lint` runs golangci-lint (which includes gosec and the gofmt check) and
then standalone gosec. CI runs the two parts as separate jobs through
`make golangci` and `make sec`.

`make itest` runs the lab smoke checks and `go test -race -tags integration`.
C0 may have no integration tests, so their absence is not an error. Once K1
adds integration tests they run in the Go container, which will need network
access to the lab; that wiring is still open.

### Pinned tools, outside go.mod

| Tool | Version | License |
| --- | --- | --- |
| golangci-lint | v2.15.0 | GPL-3.0 |
| gosec | v2.30.0 | Apache-2.0 |
| govulncheck (`golang.org/x/vuln`) | v1.10.0 | BSD-3-Clause |

Tools run with `go run module@version`, so they are not dependencies of ostoya
and are not linked into or distributed with it. This is why the GPL license of
golangci-lint does not affect the MIT license of the project. The Go checksum
database verifies the downloaded modules. The golangci-lint project recommends
its release binaries over building from source; we accept the slower build to
have one pinning mechanism for local runs and CI.

`govulncheck` downloads the Go vulnerability database from vuln.go.dev. It is a
development tool; ostoya itself gains no network connection from it.

### CI permissions

- The workflow token has only `contents: read`.
- Actions are pinned to full commit SHAs: `actions/checkout` v7.0.1 and
  `actions/setup-go` v7.1.0.
- Checkout does not persist credentials.
- No secrets and no `pull_request_target`.

### Linting

`forbidigo` bans `panic`. Test files are excluded from that one linter because
the ban in AGENTS.md covers production code. There are no other exclusions.
Files with the `integration` build tag are linted and scanned too.

### Line endings

`.gitattributes` forces LF. Checkouts with `core.autocrlf` would otherwise fail
the gofmt check and break shell scripts mounted into containers.

## Follow-ups

- The `golang:1.27` tag and the CI Go version `1.27.x` follow patch releases.
  This picks up security fixes but is not reproducible. Pin the image by digest
  before the first release (R5).
- Branch protection and required status checks are repository settings that the
  owner must configure.

## Notes

Building gosec downloads model API client libraries that it uses for its
optional AI autofix feature. ostoya never passes the gosec AI options, so no
code or findings are sent to a model provider.
