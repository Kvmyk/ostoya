#!/usr/bin/env bash
# Run only in the itest container against the disposable ssh-new target.
set -euo pipefail

work=$(mktemp -d)
tx=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
host=ostoya@ssh-new
helper=/usr/local/libexec/ostoya-apply
file=/etc/ssh/sshd_config.d/50-ostoya.conf
ssh=(ssh -o BatchMode=yes -o ConnectTimeout=3 -o ConnectionAttempts=5
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/lab/hostkeys/ssh-new
    -i /lab/client/id_ed25519)
master=("${ssh[@]}" -S "$work/control")

sed 's/%s/mlkem768x25519-sha256/' /src/cmd/ostoya-apply/50-ostoya.conf >"$work/config"
sha=$(sha256sum "$work/config" | cut -d' ' -f1)
"${master[@]}" -M -fN "$host"
step() { "${master[@]}" "$host" sudo -n -- "$helper" "$1" sshd "$tx" "${@:2}"; }

"${master[@]}" "$host" test ! -e "$file"
step backup
step arm 15
step stage "$sha" <"$work/config"
step validate
step reload
"${ssh[@]}" -o KexAlgorithms=mlkem768x25519-sha256 "$host" test -f "$file"
"${master[@]}" -O exit "$host"

# The master and all client sessions are gone while the host timer expires.
sleep 16
for attempt in {1..10}; do
    if status=$("${ssh[@]}" "$host" sudo -n -- "$helper" status sshd "$tx") &&
        grep -q '"state":"rolled-back"' <<<"$status"; then
        printf '%s\n' "$status"
        "${ssh[@]}" "$host" test ! -e "$file"
        exit 0
    fi
    sleep 1
done
echo "ssh-new did not report completed rollback" >&2
exit 1

