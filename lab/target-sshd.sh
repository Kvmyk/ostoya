#!/bin/sh
# Prepares SSH access for the "ostoya" inspection user in a lab target:
# fresh host keys, the lab client public key, and the host public keys
# published as known_hosts lines for the integration test runner.
set -eu

: "${LAB_NAME:?LAB_NAME must name this service}"

rm -f /etc/ssh/ssh_host_*
ssh-keygen -A >/dev/null
mkdir -p /run/sshd

install -d -m 0755 /etc/ssh/authorized_keys
install -m 0644 /lab/client-pub/id_ed25519.pub /etc/ssh/authorized_keys/ostoya

tmp="/lab/hostkeys/.${LAB_NAME}.tmp"
: >"$tmp"
for key in /etc/ssh/ssh_host_*_key.pub; do
    read -r type blob _ <"$key"
    printf '%s %s %s\n' "$LAB_NAME" "$type" "$blob" >>"$tmp"
done
chmod 0644 "$tmp"
mv "$tmp" "/lab/hostkeys/${LAB_NAME}"
