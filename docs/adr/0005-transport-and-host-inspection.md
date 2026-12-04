# 0005. Transport and host inspection

- Status: accepted
- Stage: K1

## Context

K1 inspects OpenSSH, nginx, Caddy and WireGuard over SSH (SPEC sections 4, 6, 12, 13). The inspection runs commands on hosts that the user owns. It must not leak private keys (invariant 2) and must not build shell strings from untrusted data. It must pin host keys, and it may only read.

## Decision

### Transport

`internal/core/transport` defines `Command{Path, Args, Sudo}`, `Result{Stdout, Stderr, ExitCode}`, `Executor{Run, Close}` and `Connector{Open(ctx, Host)}`. The section 6 `Plugin` interface and `Host` are unchanged. Plugins receive a `Connector` in their constructor (`sshd.New`, `nginx.New`, `caddy.New`, `wireguard.New`).

- Commands are argument vectors. Arguments containing NUL, CR or LF are rejected. A non-zero exit is returned in `Result`, not as an error. A missing program reports exit code 127 on both transports. Each stream is capped at 4 MiB. A command without a deadline gets 30 s.
- `LocalConnector` runs `exec.CommandContext` without a shell, with `LC_ALL=C` and a fixed `PATH`. It only accepts hosts addressed as `localhost`, `127.0.0.1`, `::1` or an empty address.
- `SSHConnector` uses `golang.org/x/crypto/ssh` with `ssh/knownhosts`. There is no trust on first use. Before dialing, it asks the known_hosts database for the pinned key types of `address:port` and fails if there are none. It then offers only those host key algorithms; RSA pins are offered only as `rsa-sha2-512` and `rsa-sha2-256`. A mismatching key fails with `ErrHostKey`. Connect and handshake are bounded by the context and a 15 s default timeout. When the context expires, the remote command gets SIGKILL and its session closes.
- SSH exec carries one string, which the remote login shell parses. Every argument is wrapped in POSIX single quotes, and an embedded `'` is written as `'\''`. A fuzz test round-trips arguments through `/bin/sh`. The inspection account must therefore have a POSIX login shell. Host certificates (`@cert-authority`) are not used for pinning in K1.

### Inspection commands

Every command is fixed in code. The only arguments taken from host output are config paths, and they must match `^/[A-Za-z0-9._@+/-]+$` without `..`. A shared helper discards any output containing `PRIVATE KEY-----` and returns `ErrSecretInOutput`. Errors name the command and its exit code but never quote output. Stored names must match `^[A-Za-z0-9][A-Za-z0-9.@+_-]{0,99}$`.

| Plugin | Commands (sudo only where marked) |
| --- | --- |
| sshd | `sshd -V`, **sudo** `sshd -T`, `ssh-keygen -lf <hostkey>.pub`, `ssh -Q kex/cipher/mac/key-sig` |
| nginx | `nginx -V`, **sudo** `nginx -T`, `openssl x509 -noout -pubkey -in <ssl_certificate>` |
| caddy | `caddy version`, `caddy build-info`, `caddy adapt --config /etc/caddy/Caddyfile` |
| wireguard | `wg --version`, **sudo** `wg show` |

- `sshd -T` needs root because it loads the host keys. Only the `.pub` path of each host key is passed to `ssh-keygen`.
- The `nginx -T` dump and the adapted Caddy JSON may contain unrelated secrets. They are parsed in memory and only TLS fields are kept. `ssl_certificate_key` is never used.
- `wg show` without arguments prints `(hidden)` for private and pre-shared keys. Any other value rejects the whole output with `ErrUnmaskedKey`. The plugin never runs `wg show <if> private-key|preshared-keys|dump` or `wg showconf`.

### Privilege model (user decision)

Inspection uses a dedicated unprivileged account with no root login. Its sudo rights are `NOPASSWD` and limited to exact argument lists:

```
ostoya ALL=(root) NOPASSWD: /usr/sbin/sshd -T, /usr/sbin/nginx -T, /usr/bin/wg show
```

Because the arguments are listed, sudo refuses `wg show wg0 private-key`, `wg show all dump` and `sshd -T -f <file>`. A lab integration test checks these refusals. Caddy needs no sudo.

### inventory.State convention (fixed by the lead, shared with probe and report)

`Algorithms` holds what is enabled, and `SupportedAlgorithms` holds what the installed software can do. Both use `category:name[:bits]`. The categories are `ssh-kex`, `ssh-cipher`, `ssh-mac`, `ssh-hostkey`, `tls-proto`, `tls-group`, `tls-cipher`, `cert-key` and `wg-psk`.

- `ssh-hostkey` lists only allowed non-certificate algorithms that have a loaded key, with that key's size, for example `ssh-hostkey:rsa-sha2-512:3072`. Supported entries have no size.
- `tls-group` uses the Go `crypto/tls` CurveID names when Go has the group: `X25519`, `CurveP256`, `CurveP384`, `CurveP521`, `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`. Other groups keep their IANA names (`X448`, `ffdhe2048`). Unknown names pass through unchanged, so the classifier sees them as unknown.
- nginx and Caddy report only explicitly configured groups, nginx protocols and ciphers. Built-in defaults depend on the TLS library version, so the TLS probe measures them instead. The one exception is Caddy's protocol range: Caddy documents TLS 1.2–1.3 as both its default and its only range, so it is reported when Caddy serves TLS.
- WireGuard reports `wg-psk:present` only if every peer has a PSK, and `wg-psk:absent` otherwise, including when there are no peers.
- `Version` reads `OpenSSH_10.0p2; OpenSSL 3.5.9`, `nginx/1.26.3; OpenSSL 3.5.9`, `Caddy v2.10.2; Go 1.25.0` or `wireguard-tools v1.0.20210914`.
- `PublicFingerprints` holds `SHA256:` SSH host key fingerprints, `SHA256:` hashes of the certificate SPKI for nginx, and `<if>:<public key>` for WireGuard.
- Inspection never sets `Level`. Only the classifier sets it.

### Lab

- The nginx, wireguard and ssh stages share a Debian `target` stage. It provides openssh-server, sudo, the `ostoya` user and `lab/sudoers`. Caddy is rebuilt from `caddy:2.10.2-alpine` with openssh-server from Alpine's official repository and needs no sudo.
- `lab/target-sshd.sh` generates fresh host keys at start. It publishes them as known_hosts lines in the `lab-hostkeys` volume and installs the client public key from `lab-client-pub`.
- The one-shot `lab-keys` service generates the ed25519 client key into the `lab-client` volume. Only `lab-keys` and the itest runner mount that volume. No key is committed.
- sudo is setuid, so targets that use it set `no-new-privileges:false`. The WireGuard peers add `SETUID`, `SETGID`, `SYS_CHROOT` and `AUDIT_WRITE` to `NET_ADMIN` so that sshd and sudo work. Any target can still write `lab-hostkeys`, which is acceptable for disposable lab fixtures.
- The nginx certificate is made world-readable (0644), as public certificates usually are. Its key stays 0600. Each nginx certificate carries a DNS SAN equal to its service name (`nginx-old`, `nginx-new`).
- Lab TLS trust: `lab/nginx-start.sh` publishes each nginx public certificate to the `lab-tls` volume, and `lab/caddy-root.sh` publishes Caddy's internal root `root.crt` there. Keys are never published. The itest entrypoint concatenates `/lab/tls/*.crt` into `/tmp/lab-roots.pem` and sets `SSL_CERT_FILE` to it, so the TLS probe verifies the lab servers against those roots only. Health checks wait for the published certificates, and nginx's check verifies its certificate by name.
- `make itest` runs the smoke check, then `go mod download` into the `ostoya-gomod` volume. It then starts `docker compose --profile itest run --rm itest`. That service is `golang:1.27` on the internal `lab` network only, with `GOPROXY=off`, `GOFLAGS=-mod=readonly` and the repository mounted read-only. It runs `go test -race -count=1 -tags integration ./...`. Integration tests skip unless `OSTOYA_LAB_CLIENT_KEY` and `OSTOYA_LAB_HOSTKEYS` are set. This settles the wiring that ADR 0003 left open.

### Amendment (K3, ADR 0011)

- `Command.Stdin []byte` carries the managed file to the root helper. It is capped at `MaxInput` (16 KiB), and `Argv` rejects a larger input, so every executor enforces the cap. It is never part of `Command.String`, so file content does not reach logs or errors. Argv stays free of content: argv is visible in `ps` and sudo logs and cannot hold newlines.
- `Pinger` (`Ping(ctx) error`) is optional. The SSH executor implements it with a `keepalive@openssh.com` global request. Any reply, including a refusal, proves the connection is alive. A missing reply closes the connection. The apply engine uses it to tell whether the original session survived a change.

## Dependency: golang.org/x/crypto v0.59.0

- Why: SPEC section 5 requires `golang.org/x/crypto/ssh` as the SSH transport, and `ssh/knownhosts` reads OpenSSH known_hosts. The standard library has no SSH implementation.
- Maintenance: the Go team maintains it. v0.59.0 (2026-11-11) was the latest release on the Go module proxy, and govulncheck v1.10.0 reports no vulnerabilities.
- Licence: BSD-3-Clause, compatible with MIT. Redistribution keeps its copyright notice.
- Transitive: `golang.org/x/sys` v0.50.0 (BSD-3-Clause, Go team). x/crypto requires `golang.org/x/text` v0.44.0, so the indirect version moves from v0.14.0 to v0.44.0 (BSD-3-Clause, Go team).

## Consequences

- Hosts need the inspection account, the three sudo rules and a POSIX login shell. A missing rule makes Inspect fail with the command and exit status.
- Groups and protocols left at their defaults show up only through the TLS probe. Inspection alone does not classify such hosts.
- Inspecting a JSON-configured Caddy, or a Caddyfile outside `/etc/caddy/Caddyfile`, is left for later stages.
