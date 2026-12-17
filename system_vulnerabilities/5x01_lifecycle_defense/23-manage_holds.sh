#!/bin/bash
set -euo pipefail

if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi
command -v apt-mark >/dev/null 2>&1 || {
    printf 'Error: apt-mark is unavailable.\n' >&2
    exit 127
}
log=/var/log/package_holds.log
if [[ -L "$log" ]]; then
    printf 'Error: refusing to read or modify symlink %s.\n' "$log" >&2
    exit 1
fi
temp_file=''
trap '[[ -z "$temp_file" ]] || rm -f -- "$temp_file"' EXIT

case "${1:-}" in
    list)
        (( $# == 1 )) || {
            printf 'Usage: %s list\n' "$0" >&2
            exit 2
        }
        printf '=== Package Hold Registry ===\n\n'
        printf '%-24s %-20s %-12s %-5s %s\n' 'Package' 'Version' 'Held Since' 'Days' 'Reason'
        total=0
        old=0
        if [[ -f "$log" ]]; then
            while IFS=$'\t' read -r timestamp package version reason; do
                [[ -n "$package" ]] || continue
                held_date=${timestamp%%T*}
                held_epoch=$(date -d "$timestamp" +%s 2>/dev/null || printf 0)
                days=$((( $(date +%s) - held_epoch ) / 86400))
                printf '%-24s %-20s %-12s %-5s %s\n' \
                    "$package" "$version" "$held_date" "$days" "$reason"
                total=$((total + 1))
                (( days > 14 )) && old=$((old + 1))
            done <"$log"
        fi
        printf '\nTotal registered holds: %s\nHolds older than 14 days: %s\n' "$total" "$old"
        printf '\nAPT holds not represented in the registry:\n'
        apt-mark showhold
        ;;
    release)
        (( $# == 2 )) || {
            printf 'Usage: %s release PACKAGE\n' "$0" >&2
            exit 2
        }
        package=$2
        [[ "$package" =~ ^[a-zA-Z0-9][a-zA-Z0-9+.-]*$ ]] || {
            printf 'Error: invalid package name.\n' >&2
            exit 2
        }
        apt-mark showhold | grep -Fxq "$package" || {
            printf 'Error: %s is not currently on hold.\n' "$package" >&2
            exit 1
        }
        if [[ -f "$log" ]]; then
            temp_file=$(mktemp "${log}.XXXXXX")
            awk -F '\t' -v package="$package" '$2 != package { print }' "$log" >"$temp_file"
            chmod --reference="$log" "$temp_file"
        fi
        printf 'Releasing hold on %s...\n' "$package"
        apt-mark unhold "$package"
        if [[ -n "$temp_file" ]]; then
            mv -- "$temp_file" "$log"
            temp_file=''
        fi
        printf '  apt-mark unhold %s: Done\n' "$package"
        printf '  Removed from %s\n\n' "$log"
        printf 'Package will be considered for upgrades on the next applicable cycle.\n'
        ;;
    *)
        printf 'Usage: %s {list|release PACKAGE}\n' "$0" >&2
        exit 2
        ;;
esac
