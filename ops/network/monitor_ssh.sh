# Sourced only by the manual retired-monitor workflow. No writes are retried.
set -euo pipefail
[[ -n "$CI_KEY" && -n "$KNOWN_HOSTS" && "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
python3 -B ops/oracle-project/inspect_readiness.py --check-request
umask 077
d=$(mktemp -d "$RUNNER_TEMP/ci-ledger-XXXXXX")
trap 'rm -rf -- "$d"' EXIT
printf '%s\n' "$CI_KEY" > "$d/key"
printf '%s\n' "$KNOWN_HOSTS" > "$d/known_hosts"
unset CI_KEY KNOWN_HOSTS
ssh_cmd=(ssh -T -i "$d/key" -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=yes
  -o "UserKnownHostsFile=$d/known_hosts" -o ConnectTimeout=12 -o HostKeyAlias=152.67.156.100)
source ops/network/select_ssh_endpoint.sh
select_project_endpoint "$GITHUB_SHA" "${ssh_cmd[@]}"
