# ostoya

Adaptive cryptographic and attack defense for homelabs and small businesses.
The name `ostoya` is a working name.

> **Status: K1 (crypto scan) in progress. Not usable yet.** The scan command
> exists, but its network probe and SSH inspection are not connected yet.
> `ostoya-trap` only prints help and its version.

## Planned modules

| Module | Purpose |
| --- | --- |
| Crypto | Keep SSH, TLS and WireGuard cryptography in line with signed policy profiles, with safe rollout and rollback. |
| Defense | Detect and track attacks, including those run by AI agents, and respond within a safe scope. |
| Patching | Install security updates and apply temporary virtual patches. |
| Agent (optional, off by default) | A defending AI agent that acts only through a deterministic safety gate. |

The full specification is in [SPEC.md](SPEC.md) (currently in Polish). Stages
and their acceptance criteria are in section 13.

## Crypto scan

```sh
ostoya crypto scan --target ssh=server.example --target tls=web.example:443 \
  --inspect ostoya@server.example --identity ./id_ostoya --known-hosts ./known_hosts \
  --format cbom --out report.cbom.json
```

`--format` is `json` (default), `cbom` (CycloneDX 1.6) or `sarif` (2.1.0).
`--inspect` logs in as a dedicated unprivileged user; root login is refused. The
exit status is 0 if everything was assessed, 1 if something could not be scanned
or written, and 2 on a usage error.

Levels: 3 strengthened hybrid, 2 hybrid (target), 1 classical, 0 forbidden or
unknown. A service gets level 0 if any enabled protocol, key exchange or key is
forbidden or unknown, and otherwise the level of its best key exchange. Reports
also show the weakest accepted level. See
[ADR 0006](docs/adr/0006-crypto-levels-and-reports.md).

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
