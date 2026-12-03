#!/bin/sh
# Waits for Caddy's internal CA and publishes its public root certificate
# (never root.key) in the lab-tls volume so the itest runner can trust it.
set -eu

root=/data/caddy/pki/authorities/local/root.crt
for _ in $(seq 1 120); do
    if [ -s "$root" ]; then
        install -m 0644 "$root" /lab/tls/.caddy.tmp
        mv /lab/tls/.caddy.tmp /lab/tls/caddy.crt
        exit 0
    fi
    sleep 1
done
echo "caddy internal root CA not found" >&2
exit 1
