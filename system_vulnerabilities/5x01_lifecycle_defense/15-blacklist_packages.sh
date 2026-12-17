#!/bin/bash
set -euo pipefail

printf '=== Package Blacklist Configuration ===\n\n'
if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi

config=/etc/apt/apt.conf.d/99local-package-blacklist
temp_file=$(mktemp)
cat >"$temp_file" <<'APT'
Unattended-Upgrade::Package-Blacklist:: "^apache2$";
Unattended-Upgrade::Package-Blacklist:: "^apache2-bin$";
Unattended-Upgrade::Package-Blacklist:: "^mysql-server$";
Unattended-Upgrade::Package-Blacklist:: "^mysql-server.*$";
Unattended-Upgrade::Package-Blacklist:: "^nginx$";
Unattended-Upgrade::Package-Blacklist:: "^docker-ce$";
APT
install -o root -g root -m 0644 "$temp_file" "$config"
rm -f -- "$temp_file"

printf 'Adding to Unattended-Upgrade::Package-Blacklist:\n'
printf '  + "^apache2$"\n  + "^apache2-bin$"\n  + "^mysql-server$"\n'
printf '  + "^mysql-server.*$"\n  + "^nginx$"\n  + "^docker-ce$"\n'
printf '\nBlacklist written to %s\n' "$config"
printf 'These packages will NOT be automatically upgraded.\nManual review required for security updates.\n'
