#!/usr/bin/env bash
# Use only the hosted runner's Ubuntu archive for Ubuntu packages. Do not
# consult unrelated vendor indexes or change the host's source configuration.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted && ${RUNNER_OS:-} == Linux ]] ||
    { echo 'DISPOSABLE_LINUX_RUNNER_REQUIRED' >&2; exit 2; }

source_list=/etc/apt/sources.list.d/ubuntu.sources
if [[ ! -s "$source_list" ]]; then
    source_list=/etc/apt/sources.list.d/ubuntu.list
    [[ -s "$source_list" ]] || source_list=/etc/apt/sources.list
    grep -Eq '^deb .*([.]ubuntu[.]com|/etc/apt/apt-mirrors[.]txt)' "$source_list" ||
        { echo 'UBUNTU_ARCHIVE_NOT_FOUND' >&2; exit 2; }
fi
config=$(mktemp "${RUNNER_TEMP:?}/ubuntu-apt.XXXXXXXX")
trap 'rm -f -- "$config"' EXIT
{
    printf 'Dir::Etc::sourcelist "%s";\n' "$source_list"
    printf '%s\n' 'Dir::Etc::sourceparts "-";' 'Acquire::Retries "3";'
} >"$config"
case ${1:-} in
    browsers)
        python=${2:?absolute path to the runner Python with Playwright}
        [[ "$python" == /* && -x "$python" ]]
        # Invoke install-deps as root so its own sudo cannot strip APT_CONFIG.
        # Browser downloads and tests still run as the nonprivileged runner.
        runtime_lib=$("$python" -I -c 'import sysconfig; print(sysconfig.get_config_var("LIBDIR"))')
        sudo env APT_CONFIG="$config" LD_LIBRARY_PATH="$runtime_lib" "$python" -I -m playwright install-deps chromium firefox
        "$python" -m playwright install chromium firefox
        ;;
    lifecycle|ports)
        packages=(wireguard-tools ipset iproute2 iptables iperf3)
        if [[ $1 == lifecycle ]]; then
            packages+=(caddy python3-venv openssh-server)
        fi
        sudo env APT_CONFIG="$config" apt-get update
        sudo env APT_CONFIG="$config" DEBIAN_FRONTEND=noninteractive apt-get install -y "${packages[@]}"
        ;;
    *) echo 'UNKNOWN_DEPENDENCY_SET' >&2; exit 2 ;;
esac
