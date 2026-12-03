#!/bin/sh
set -eu

umask 077
mkdir -p /run/wireguard
wg genkey > /run/wireguard/private.key
wg pubkey < /run/wireguard/private.key > "/exchange/${PEER_NAME}.tmp"
mv "/exchange/${PEER_NAME}.tmp" "/exchange/${PEER_NAME}.pub"

WG_PROCESS=
trap 'if [ -n "$WG_PROCESS" ]; then kill "$WG_PROCESS" 2>/dev/null || true; fi' EXIT
trap 'exit 0' INT TERM
wireguard-go -f wg0 &
WG_PROCESS=$!
for attempt in $(seq 1 30); do
    if ip link show wg0 >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
ip addr add "$TUNNEL_IP/30" dev wg0
wg set wg0 listen-port 51820 private-key /run/wireguard/private.key
ip link set wg0 up

# Refresh peer configuration if the other container was recreated.
while kill -0 "$WG_PROCESS" 2>/dev/null; do
    if [ -s "/exchange/${OTHER_NAME}.pub" ]; then
        peer_key=$(cat "/exchange/${OTHER_NAME}.pub")
        if [ "$peer_key" != "${configured_key:-}" ]; then
            if [ -n "${configured_key:-}" ]; then
                wg set wg0 peer "$configured_key" remove
            fi
            wg set wg0 peer "$peer_key" allowed-ips "$OTHER_IP/32" endpoint "$OTHER_NAME:51820"
            configured_key=$peer_key
        fi
    fi
    sleep 2
done
exit 1
