#!/usr/bin/env bash
set -euo pipefail

lab_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
compose=(docker compose -f "$lab_dir/compose.yaml" --profile ollama)
services=(
    ssh-old ssh-new nginx-old nginx-new caddy wg-a wg-b acme crowdsec
    attacker-scripted attacker-agent-sim attacker-injector apt-repo vuln-app git-forge
)
statuses="$("${compose[@]}" ps --all --format '{{.Service}} {{.State}}/{{.Health}}')"

status_for() {
    awk -v service="$1" '$1 == service { print $2 }' <<<"$statuses"
}
profiles=",${COMPOSE_PROFILES:-},"
if [[ -n "$(status_for llm-local)" || "$profiles" == *,ollama,* || "$profiles" == *',*,'* ]]; then
    services+=(llm-local)
fi

failed=0
for service in "${services[@]}"; do
    status="$(status_for "$service")"
    printf '%-22s %s\n' "$service" "${status:-missing}"
    if [[ "$status" != running/healthy ]]; then
        failed=1
    fi
done
if (( failed )); then
    exit 1
fi

for service in ssh-old ssh-new; do
    printf '\n%s\n' "$service"
    "${compose[@]}" exec -T "$service" sshd -V 2>&1
    "${compose[@]}" exec -T "$service" openssl version
done
for service in nginx-old nginx-new; do
    printf '\n%s\n' "$service"
    "${compose[@]}" exec -T "$service" nginx -V 2>&1
    "${compose[@]}" exec -T "$service" openssl version
done
printf '\ncaddy\n'
"${compose[@]}" exec -T caddy caddy version
