#!/bin/bash
set -euo pipefail

printf '=== Security Updates ===\n\n'
if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi
command -v apt-get >/dev/null 2>&1 || {
    printf 'Error: apt-get is unavailable.\n' >&2
    exit 127
}

codename=$(. /etc/os-release && printf '%s' "${VERSION_CODENAME:-}")
if [[ -z "$codename" ]]; then
    printf 'Error: unable to determine the distribution codename.\n' >&2
    exit 1
fi
security_target="${codename}-security"
printf 'Fetching security update list...\nSource: %s\n' "$security_target"
apt-get update

simulation=$(apt-get -s -t "$security_target" upgrade)
package_count=$(awk '$1 == "Inst" { n++ } END { print n+0 }' <<<"$simulation")
printf '\nAvailable security updates: %s packages\n' "$package_count"
awk '
    $1 == "Inst" {
        version=$0
        sub(/^Inst [^ ]+ \[[^]]+\] \(/, "", version)
        sub(/[[:space:]].*$/, "", version)
        printf "  %s: %s\n", $2, version
    }
' <<<"$simulation"

if (( package_count > 0 )); then
    printf '\nApplying security updates...\n'
    DEBIAN_FRONTEND=noninteractive apt-get -y -t "$security_target" upgrade
    printf '  %s packages upgraded.\n' "$package_count"
else
    printf '\nNo package upgrades are currently available from %s.\n' "$security_target"
fi

remaining=$(apt-get -s -t "$security_target" upgrade | awk '$1 == "Inst" { n++ } END { print n+0 }')
if (( remaining > 0 )); then
    printf 'Error: %s security-targeted package upgrades remain pending.\n' "$remaining" >&2
    exit 1
fi
printf '\nVerification:\n  Pending security-targeted updates: 0\n\n'
printf 'Security updates applied successfully.\n'
