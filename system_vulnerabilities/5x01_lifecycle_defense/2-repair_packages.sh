#!/bin/bash
set -euo pipefail

printf '=== Package Repair ===\n\n'
if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi

printf 'Configuring interrupted packages...\n'
dpkg --configure -a

printf '\nFixing broken dependencies...\n'
apt-get -f install -y

audit_output=$(dpkg --audit 2>&1)
if [[ -n "$audit_output" ]]; then
    printf 'Error: dpkg still reports packages requiring attention:\n%s\n' "$audit_output" >&2
    exit 1
fi
if ! apt-get check; then
    printf 'Error: apt-get check found broken dependencies.\n' >&2
    exit 1
fi

printf '\nVerification:\n'
printf '  Half-configured packages: 0\n'
printf '  Broken dependencies: 0\n\n'
printf 'Package database: CONSISTENT\n'
