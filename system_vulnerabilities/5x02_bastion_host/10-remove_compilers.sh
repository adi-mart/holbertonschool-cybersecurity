#!/bin/bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
require_root
require_command apt-get
require_command dpkg-query

inventory=$(dpkg-query -W -f='${binary:Package} ${db:Status-Abbrev}\n') || {
    printf 'Error: could not read the installed package inventory.\n' >&2
    exit 1
}
mapfile -t packages < <(
    awk '$2 ~ /^ii/ && ($1 == "gcc" || $1 == "g++" || $1 == "make" || $1 == "build-essential" || $1 ~ /^gcc-[0-9]+$/ || $1 ~ /^g\+\+-[0-9]+$/) { print $1 }' <<< "$inventory"
)

printf '=== Development Tools Removal ===\n\nChecking dependencies before removal...\n'
if ((${#packages[@]} == 0)); then
    printf '  No compiler or build-tool packages found.\n\nCompilers already absent.\n'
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
    if command -v "$package" >/dev/null 2>&1; then
        printf '  %s: Still available at %s\n' "$package" "$(command -v "$package")"
    else
        printf '  %s: Not found\n' "$package"
    fi
done
printf '\nDevelopment tools removal completed.\n'
