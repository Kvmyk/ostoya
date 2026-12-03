ARG DEBIAN_RELEASE=13
FROM debian:${DEBIAN_RELEASE}-slim AS base
ENV DEBIAN_FRONTEND=noninteractive

FROM base AS ssh
RUN apt-get update && apt-get install -y --no-install-recommends openssh-server openssl && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_* && mkdir -p /run/sshd
COPY sshd_config /etc/ssh/sshd_config
CMD ["sh", "-ec", "ssh-keygen -A; exec /usr/sbin/sshd -D -e"]

FROM base AS nginx
RUN apt-get update && apt-get install -y --no-install-recommends nginx openssl curl && rm -rf /var/lib/apt/lists/*
COPY nginx.conf /etc/nginx/nginx.conf
CMD ["sh", "-ec", "umask 077; openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 7 -subj /CN=nginx -keyout /run/nginx.key -out /run/nginx.crt; exec nginx -g 'daemon off;'"]

FROM base AS wireguard
RUN apt-get update && apt-get install -y --no-install-recommends wireguard-go wireguard-tools iproute2 iputils-ping && rm -rf /var/lib/apt/lists/*
COPY wireguard.sh /usr/local/bin/wireguard-fixture
CMD ["sh", "/usr/local/bin/wireguard-fixture"]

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
