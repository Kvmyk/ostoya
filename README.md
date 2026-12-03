# ostoya

Adaptive cryptographic and attack defense for homelabs and small businesses.
The name `ostoya` is a working name.

> **Status: C0 (core and skeleton). Not usable yet.** The `ostoya` and
> `ostoya-trap` commands only print help and their version.

## Planned modules

| Module | Purpose |
| --- | --- |
| Crypto | Keep SSH, TLS and WireGuard cryptography in line with signed policy profiles, with safe rollout and rollback. |
| Defense | Detect and track attacks, including those run by AI agents, and respond within a safe scope. |
| Patching | Install security updates and apply temporary virtual patches. |
| Agent (optional, off by default) | A defending AI agent that acts only through a deterministic safety gate. |

The full specification is in [SPEC.md](SPEC.md) (currently in Polish). Stages
and their acceptance criteria are in section 13.

## Development

Requirements: Docker with Compose, `make` and `bash`. A local Go installation
is not needed: Go targets run in the `golang:1.27` image.

| Command | What it does |
| --- | --- |
| `make test` | Unit tests with the race detector |
| `make lint` | golangci-lint and gosec |
| `make sec` | gosec only |
| `make vuln` | govulncheck (downloads the Go vulnerability database) |
| `make lab-up` | Start the test lab and run its smoke checks |
| `make itest` | Lab smoke checks and integration tests (needs a running lab) |
| `make lab-down` | Stop the lab and remove its volumes |

Without `make` on the host, run it inside the container (Go targets only):

```sh
docker run --rm -v "$PWD:/src" -w /src golang:1.27 make test
```

With a local Go 1.27 toolchain, add `DOCKER=0`.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
