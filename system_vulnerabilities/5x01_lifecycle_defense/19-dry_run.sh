#!/bin/bash
set -euo pipefail

printf '=== Unattended-Upgrades Dry Run ===\n\n'
if (( EUID != 0 )); then
    printf 'Error: run this script as root for a representative unattended-upgrades simulation.\n' >&2
    exit 1
fi
for command_name in unattended-upgrade apt-get apt-config dpkg-query; do
    command -v "$command_name" >/dev/null 2>&1 || {
        printf 'Error: %s is unavailable.\n' "$command_name" >&2
        exit 127
    }
done

codename=$(. /etc/os-release && printf '%s' "${VERSION_CODENAME:-}")
[[ -n "$codename" ]] || {
    printf 'Error: unable to determine the distribution codename.\n' >&2
    exit 1
}
temp_dir=$(mktemp -d)
trap 'rm -rf "$temp_dir"' EXIT

printf 'Running simulation...\n'
unattended-upgrade --dry-run --debug >"$temp_dir/unattended.log" 2>&1 || {
    sed 's/^/  /' "$temp_dir/unattended.log" >&2
    printf 'Error: unattended-upgrades dry run failed.\n' >&2
    exit 1
}
apt-get -s -t "${codename}-security" upgrade >"$temp_dir/security.log"
apt-get -s upgrade >"$temp_dir/all.log"
awk '$1 == "Inst" { print $2 }' "$temp_dir/security.log" | sort -u >"$temp_dir/security-packages"
awk '$1 == "Inst" { print $2 }' "$temp_dir/all.log" | sort -u >"$temp_dir/all-packages"

apt-config dump |
    sed -n '/Unattended-Upgrade::Package-Blacklist/ s/.*"\(.*\)".*/\1/p' |
    sort -u >"$temp_dir/blacklist"
dpkg-query -W -f='${db:Status-Status}\t${binary:Package}\n' 2>/dev/null |
    awk -F '\t' '$1 == "installed" { print $2 }' >"$temp_dir/installed"

security_count=0
blacklisted_count=0
nonsecurity_count=0
printf '\nPackages that WOULD be upgraded from the security pocket:\n'
while IFS= read -r package; do
    [[ -n "$package" ]] || continue
    is_blacklisted=0
    while IFS= read -r pattern; do
        [[ -n "$pattern" ]] || continue
        if grep -Eq -- "$pattern" <<<"$package"; then
            is_blacklisted=1
            break
        fi
    done <"$temp_dir/blacklist"
    if (( is_blacklisted )); then
        continue
    fi
    version=$(awk -v package="$package" '
        $1 == "Inst" && $2 == package {
            value=$0
            sub(/^Inst [^ ]+ \[[^]]+\] \(/, "", value)
            sub(/[[:space:]].*$/, "", value)
            print value
            exit
        }
    ' "$temp_dir/security.log")
    printf '  %s (%s; security-targeted simulation)\n' "$package" "${version:-version shown by APT}"
    security_count=$((security_count + 1))
done <"$temp_dir/security-packages"
(( security_count > 0 )) || printf '  None\n'

printf '\nPackages PROTECTED by blacklist:\n'
while IFS= read -r package; do
    [[ -n "$package" ]] || continue
    while IFS= read -r pattern; do
        [[ -n "$pattern" ]] || continue
        if grep -Eq -- "$pattern" <<<"$package"; then
            printf '  %s (blacklisted - manual review required)\n' "$package"
            blacklisted_count=$((blacklisted_count + 1))
            break
        fi
    done <"$temp_dir/blacklist"
done <"$temp_dir/installed"
(( blacklisted_count > 0 )) || printf '  None installed\n'

printf '\nPackages NOT in the security-targeted upgrade simulation:\n'
while IFS= read -r package; do
    [[ -n "$package" ]] || continue
    if ! grep -Fxq "$package" "$temp_dir/security-packages"; then
        printf '  %s (available outside the security-targeted simulation; skipped)\n' "$package"
        nonsecurity_count=$((nonsecurity_count + 1))
    fi
done <"$temp_dir/all-packages"
(( nonsecurity_count > 0 )) || printf '  None\n'

reboot_required=NO
if [[ -f /var/run/reboot-required ]] ||
    grep -Eq '^(linux-image|linux-generic|linux-modules|libc6)' "$temp_dir/security-packages"; then
    reboot_required=YES
fi

apt_config=$(apt-config dump)
if ! grep -q 'Unattended-Upgrade::Allowed-Origins.*security' <<<"$apt_config"; then
    printf 'Error: no security origin is active in unattended-upgrades.\n' >&2
    exit 1
fi
if [[ ! -s "$temp_dir/blacklist" ]]; then
    printf 'Error: package blacklist is empty or not loaded.\n' >&2
    exit 1
fi

printf '\nSimulation summary:\n'
printf '  Would upgrade: %s packages\n' "$security_count"
printf '  Blacklisted installed packages: %s\n' "$blacklisted_count"
printf '  Skipped (non-security-targeted): %s packages\n' "$nonsecurity_count"
printf '  Reboot required: %s\n\n' "$reboot_required"
printf 'Configuration validation: PASSED\n'
