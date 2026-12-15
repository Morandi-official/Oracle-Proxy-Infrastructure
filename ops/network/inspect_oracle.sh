#!/usr/bin/env bash
# A scheduled check must never execute an arbitrary historical request.json.
set -euo pipefail
[[ "$GITHUB_REF" == refs/heads/main && "$GITHUB_SHA" =~ ^[a-f0-9]{40}$ ]]
[[ "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
[[ -n "$CI_KEY" && -n "$KNOWN_HOSTS" ]] || {
  echo '::error::Oracle read-only SSH credentials were not passed to the inspection job.'
  exit 2
}
umask 077
directory=$(mktemp -d "$RUNNER_TEMP/oracle-inspect-XXXXXX")
trap 'rm -rf -- "$directory"' EXIT
printf '%s\n' "$CI_KEY" > "$directory/key"
printf '%s\n' "$KNOWN_HOSTS" > "$directory/known_hosts"
unset CI_KEY KNOWN_HOSTS
ssh_cmd=(ssh -T -i "$directory/key" -o BatchMode=yes -o IdentitiesOnly=yes
  -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$directory/known_hosts"
  -o ConnectTimeout=12 -o ServerAliveInterval=5 -o ServerAliveCountMax=4
  -o HostKeyAlias=152.67.156.100)

# This exact request dispatches only the sealed console readback and relay
# inspector. Some other project preflights perform maintenance.
python3 -B ops/oracle-project/inspect_readiness.py --check-request
# Try the inspection directly. A separate logs probe on every cron tick
# would double the number of authenticated sessions and GitHub API requests.
mapfile -t targets < <(python3 ops/network/endpoint_catalog.py --legacy)
for delay in 0 6 15 30; do
  if ((delay)); then sleep "$delay"; fi
  for target in "${targets[@]}"; do
    if "${ssh_cmd[@]}" "oracle-project-ci@$target" "preflight $GITHUB_SHA" </dev/null > "$directory/report"; then
      python3 -B ops/oracle-project/inspect_readiness.py "$directory/report"
      exit 0
    fi
  done
  if [[ "$GITHUB_EVENT_NAME" == push || "$GITHUB_EVENT_NAME" == schedule ]]; then
    latest=$(gh api "repos/$GITHUB_REPOSITORY/git/ref/heads/main" --jq '.object.sha' || true)
    if [[ "$latest" =~ ^[a-f0-9]{40}$ && "$latest" != "$GITHUB_SHA" ]]; then
      echo '::notice::Main advanced. This older revision cannot authorize checks or release artifacts.'
      echo 'superseded=true' >> "$GITHUB_OUTPUT"
      exit 0
    fi
  fi
done
echo '::error::Oracle inspection unavailable after four attempts. Check the pinned SSH endpoint, current main and operation lock.'
exit 2
