#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
require_root
require_command apt-get

packages=()
for package in gcc g++ make; do
    if dpkg-query -W -f='${db:Status-Abbrev}' "$package" 2>/dev/null | grep -q '^ii'; then
        packages+=("$package")
    fi
done

printf '=== Development Tools Removal ===\n\nChecking dependencies before removal...\n'
if ((${#packages[@]} == 0)); then
    printf '  gcc, g++, make: no installed packages found\n\nCompilers already absent.\n'
    exit 0
fi
apt-get -s purge "${packages[@]}"
printf '\nPackages selected: %s\n' "${packages[*]}"
if ! confirm 'Remove the listed compiler packages and unused dependencies?'; then
    printf 'Cancelled; no packages were changed.\n'
    exit 0
fi

printf '\nRemoving packages...\n'
if [[ ${HARDENING_ASSUME_YES:-0} == 1 ]]; then
    apt-get -y purge "${packages[@]}"
else
    apt-get purge "${packages[@]}"
fi
printf '\nCleanup...\n  Removing orphaned dependencies...\n'
if [[ ${HARDENING_ASSUME_YES:-0} == 1 ]]; then
    apt-get -y autoremove
else
    apt-get autoremove
fi
printf '\nVerification:\n'
for package in gcc g++ make; do
    if dpkg-query -W -f='${db:Status-Abbrev}' "$package" 2>/dev/null | grep -q '^ii'; then
        printf '  %s: Still installed\n' "$package"
    else
        printf '  %s: Not found\n' "$package"
    fi
done
printf '\nDevelopment tools removal completed.\n'
