# 0004. Run C0 fixtures on an internal Compose network

Status: Accepted

## Context

C0 needs repeatable, disposable service endpoints. The legacy and current SSH and TLS fixtures have to represent the versions actually supplied by Debian.

## Decision

Use Debian 12 and 13 images by tag and install packages from Debian's official signed repositories. Use upstream tagged images for Caddy, Gitea, CrowdSec, BusyBox, Ollama, and the Pebble binary. Record the observed SSH and OpenSSL versions through the smoke check. Pinning image digests is a follow-up.

Use a Compose internal network with no published ports. Generate private keys at container start and keep them with their generating service. The WireGuard coordination volume contains only public keys. Scope its extra privileges to `NET_ADMIN` and `/dev/net/tun` for the two peers. The three idle placeholders run without capabilities as an unprivileged user.

The signed package repository uses a fresh test signing key and serves a harmless package. Its signing key is disposable and its public key is for lab clients only. Gitea and CrowdSec use local state. Ollama is opt-in and accepts a locally supplied model.

## Consequences

The fixtures require a Linux Docker daemon with TUN support. C0 checks fixture readiness and package versions. The static HTTP fixture and idle services provide endpoints for subsequent stages.


## Observed Debian versions

| Fixture | Service version | OpenSSL reported by the service | OpenSSL CLI |
| --- | --- | --- | --- |
| ssh-old | OpenSSH 9.2 | 3.0.22 | 3.0.22 |
| ssh-new | OpenSSH 10.0p2 | 3.5.9 | 3.5.9 |
| nginx-old | nginx 1.22.1 | 3.0.22 | 3.0.22 |
| nginx-new | nginx 1.26.3 | Built with 3.5.10, running with 3.5.9 | 3.5.9 |

The running versions match the OpenSSH and OpenSSL version ranges in SPEC section 12. The nginx-new build and runtime OpenSSL patch versions differ in the Debian packages tested.
