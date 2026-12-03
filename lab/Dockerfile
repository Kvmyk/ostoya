ARG DEBIAN_RELEASE=13
FROM debian:${DEBIAN_RELEASE}-slim AS base
ENV DEBIAN_FRONTEND=noninteractive

# Targets reached by the integration tests over SSH as the unprivileged
# "ostoya" user. Its sudo rights are limited to the read-only commands in
# lab/sudoers. Host keys are generated at container start (target-sshd.sh).
FROM base AS target
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssl sudo && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* \
    && useradd --create-home --shell /bin/sh ostoya && usermod -p '*' ostoya
COPY sshd_config /etc/ssh/sshd_config
COPY --chmod=0440 sudoers /etc/sudoers.d/ostoya
COPY target-sshd.sh /usr/local/bin/lab-sshd

FROM target AS ssh
CMD ["sh", "-ec", "sh /usr/local/bin/lab-sshd; exec /usr/sbin/sshd -D -e"]

FROM target AS nginx
RUN apt-get update && apt-get install -y --no-install-recommends nginx curl && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /etc/nginx/ostoya
COPY nginx.conf /etc/nginx/nginx.conf
COPY nginx-start.sh /usr/local/bin/lab-nginx
CMD ["sh", "-ec", "sh /usr/local/bin/lab-sshd; /usr/sbin/sshd -e; exec sh /usr/local/bin/lab-nginx"]

FROM target AS wireguard
RUN apt-get update && apt-get install -y --no-install-recommends wireguard-go wireguard-tools iproute2 iputils-ping && rm -rf /var/lib/apt/lists/*
COPY wireguard.sh /usr/local/bin/wireguard-fixture
CMD ["sh", "-ec", "sh /usr/local/bin/lab-sshd; /usr/sbin/sshd -e; exec sh /usr/local/bin/wireguard-fixture"]

FROM caddy:2.10.2-alpine AS caddy
RUN apk add --no-cache openssh-server \
    && adduser -D -s /bin/sh ostoya && sed -i -E 's/^ostoya:[^:]*:/ostoya:*:/' /etc/shadow
COPY sshd_config /etc/ssh/sshd_config
COPY target-sshd.sh /usr/local/bin/lab-sshd
RUN mkdir -p /etc/caddy/ostoya
COPY caddy-root.sh /usr/local/bin/lab-caddy-root
CMD ["sh", "-ec", "sh /usr/local/bin/lab-sshd; /usr/sbin/sshd -e; sh /usr/local/bin/lab-caddy-root & exec caddy run --config /etc/caddy/Caddyfile --adapter caddyfile"]

FROM base AS keygen
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client && rm -rf /var/lib/apt/lists/*

FROM base AS aptly
RUN apt-get update && apt-get install -y --no-install-recommends aptly gnupg curl && rm -rf /var/lib/apt/lists/*
COPY aptly.sh /usr/local/bin/aptly-fixture
CMD ["sh", "/usr/local/bin/aptly-fixture"]

FROM ghcr.io/letsencrypt/pebble:2.8.0 AS pebble-upstream
FROM base AS pebble
RUN apt-get update && apt-get install -y --no-install-recommends openssl curl && rm -rf /var/lib/apt/lists/*
COPY --from=pebble-upstream /app /usr/local/bin/pebble
COPY pebble.json /etc/pebble.json
CMD ["sh", "-ec", "umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 7 -subj /CN=acme -addext subjectAltName=DNS:acme,DNS:localhost -keyout /run/pebble.key -out /run/pebble.crt; exec pebble -config /etc/pebble.json"]
