#!/bin/bash
set -euo pipefail

printf '=== Automatic Reboot Policy ===\n\n'
if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi

config=/etc/apt/apt.conf.d/50unattended-upgrades
[[ -f "$config" ]] || {
    printf 'Error: %s does not exist; install unattended-upgrades first.\n' "$config" >&2
    exit 1
}
backup="${config}.backup.$(date +%Y%m%d%H%M%S)"
cp -p -- "$config" "$backup"
temp_file=$(mktemp)
awk '
    BEGIN {
        key[1]="Automatic-Reboot"
        value[1]="true"
        key[2]="Automatic-Reboot-Time"
        value[2]="04:00"
        key[3]="Automatic-Reboot-WithUsers"
        value[3]="false"
    }
    {
        for (i=1; i<=3; i++) {
            directive="Unattended-Upgrade::" key[i]
            if ($1 == directive) {
                if (!seen[i]++) print directive " \"" value[i] "\";"
                next
            }
        }
        print
    }
    END {
        for (i=1; i<=3; i++) {
            if (!seen[i]) print "Unattended-Upgrade::" key[i] " \"" value[i] "\";"
        }
    }
' "$config" >"$temp_file"
install -o root -g root -m 0644 "$temp_file" "$config"
rm -f -- "$temp_file"

if ! effective=$(apt-config dump); then
    cp -p -- "$backup" "$config"
    printf 'Error: apt-config could not parse the updated configuration; original restored.\n' >&2
    exit 1
fi
for setting in \
    'Unattended-Upgrade::Automatic-Reboot "true";' \
    'Unattended-Upgrade::Automatic-Reboot-Time "04:00";' \
    'Unattended-Upgrade::Automatic-Reboot-WithUsers "false";'; do
    if ! grep -Fqx "$setting" <<<"$effective"; then
        cp -p -- "$backup" "$config"
        printf 'Error: APT did not load "%s"; original configuration restored.\n' "$setting" >&2
        exit 1
    fi
done

printf 'Configuring %s...\n\n' "$config"
printf 'Reboot settings:\n'
printf '  Automatic-Reboot: "true"\n'
printf '  Automatic-Reboot-Time: "04:00"\n'
printf '  Automatic-Reboot-WithUsers: "false"\n\n'
printf 'Additional safeguards:\n'
printf '  Reboot only when unattended-upgrades detects a reboot is required\n'
printf '  Skip reboot if users are logged in\n\n'
printf 'Reboot policy configured.\n'
printf 'System will auto-reboot at 04:00 when a reboot is required.\n'
