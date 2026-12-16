#!/bin/bash
set -euo pipefail

printf '=== Security-Only Configuration ===\n\n'
if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi
config=/etc/apt/apt.conf.d/50unattended-upgrades
[[ -f "$config" ]] || {
    printf 'Error: %s does not exist; install unattended-upgrades first.\n' "$config" >&2
    exit 1
}
cp -p -- "$config" "${config}.backup.$(date +%Y%m%d%H%M%S)"
temp_file=$(mktemp)
awk '
    BEGIN {
        print "Unattended-Upgrade::Allowed-Origins {"
        print "    \"${distro_id}:${distro_codename}-security\";"
        print "    \"${distro_id}ESMApps:${distro_codename}-apps-security\";"
        print "    \"${distro_id}ESM:${distro_codename}-infra-security\";"
        print "};"
        skip_block = 0
    }
    !skip_block && /^[[:space:]]*Unattended-Upgrade::Allowed-Origins[[:space:]]*\{/ {
        skip_block = 1
        next
    }
    skip_block && /^[[:space:]]*};/ {
        skip_block = 0
        next
    }
    skip_block { next }
    { print }
    END {
        if (skip_block) exit 2
    }
' "$config" >"$temp_file" || {
    rm -f -- "$temp_file"
    printf 'Error: malformed Allowed-Origins block; backup preserved and configuration unchanged.\n' >&2
    exit 1
}
cat "$temp_file" >"$config"
rm -f -- "$temp_file"
chmod 0644 "$config"

printf 'Configuring %s...\n\n' "$config"
printf 'Allowed-Origins:\n'
printf '  [ENABLED]  "${distro_id}:${distro_codename}-security"\n'
printf '  [ENABLED]  "${distro_id}ESMApps:${distro_codename}-apps-security"\n'
printf '  [ENABLED]  "${distro_id}ESM:${distro_codename}-infra-security"\n'
printf '  [DISABLED] "${distro_id}:${distro_codename}-updates"\n'
printf '  [DISABLED] "${distro_id}:${distro_codename}-backports"\n'
printf '\nSecurity-only filter applied.\nOnly configured security origins will be considered for automatic upgrades.\n'
