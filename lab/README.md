# Ostoya C0 lab

Run from the repository root with Docker Engine in Linux container mode, Docker Compose v2, and Bash. The Docker host must provide `/dev/net/tun`.

```sh
docker compose -f lab/compose.yaml up -d --build --wait
bash lab/smoke.sh
docker compose -f lab/compose.yaml down -v
```

The smoke check prints container health and the actual OpenSSH, nginx, OpenSSL, and Caddy versions. Compose places every service on its internal network and publishes no ports. Use `docker compose -f lab/compose.yaml exec` to run a client on that network. In CI, serialize runs sharing the same Docker daemon or set a distinct `COMPOSE_PROJECT_NAME`. Teardown with `-v` removes the disposable lab volumes.

- OpenSSH uses generated host keys and a key-only configuration. No client identity is provisioned in C0. The nginx servers use fresh self-signed certificates and both serve `/health` over TLS. Caddy uses its own local CA.
- WireGuard peers use separate private keys, a volume containing only their public keys, and an isolated tunnel. Each peer's readiness check pings the other over the tunnel.
- Pebble exposes the ACME directory at `https://acme:14000/dir`. The test client can copy the generated public trust certificate from `/run/pebble.crt` in the Pebble container. CrowdSec exposes its Local API inside the lab.
- Aptly serves `http://apt-repo:8080` with suite `lab`, component `main`, and versions 1.0 and 2.0 of `ostoya-lab-fixture`. The public test keyring is served at `/lab-archive-keyring.gpg` for lab-only clients. Gitea uses local SQLite. The three attacker fixtures are idle, and `vuln-app` serves a static page.
- To enable Ollama, set `COMPOSE_PROFILES=ollama` for startup, smoke, and teardown, or pass `--profile ollama` to the Compose commands. To import a model offline, copy an approved local GGUF into the container with `docker compose --profile ollama -f lab/compose.yaml cp`, then use `ollama create` with a Modelfile referring to that local GGUF. The C0 check only needs the API and starts with an empty model store.
