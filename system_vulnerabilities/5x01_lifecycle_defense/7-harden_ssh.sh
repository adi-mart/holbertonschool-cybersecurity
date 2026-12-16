#!/bin/bash
set -euo pipefail

printf '=== SSH Hardening ===\n\n'
if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi
config=/etc/ssh/sshd_config
[[ -f "$config" ]] || {
    printf 'Error: %s does not exist.\n' "$config" >&2
    exit 1
}
command -v sshd >/dev/null 2>&1 || {
    printf 'Error: sshd is unavailable.\n' >&2
    exit 127
}
backup="${config}.backup.$(date +%Y%m%d%H%M%S)"
cp -p -- "$config" "$backup"
printf 'Backup created: %s\n\n' "$backup"

printf 'Applying hardening measures...\n'
printf '  PermitRootLogin: set to no\n'
printf '  PasswordAuthentication: set to no (ensure keys work first)\n'
printf '  X11Forwarding: set to no\n'
printf '  MaxAuthTries: set to 3\n'
printf '  ClientAliveInterval: set to 300\n'
printf '  ClientAliveCountMax: set to 2\n'
temp_file=$(mktemp)
awk '
    BEGIN {
        print "PermitRootLogin no"
        print "PasswordAuthentication no"
        print "X11Forwarding no"
        print "MaxAuthTries 3"
        print "ClientAliveInterval 300"
        print "ClientAliveCountMax 2"
        in_match = 0
    }
    /^[[:space:]]*Match[[:space:]]/ { in_match = 1 }
    !in_match && tolower($1) ~ /^(permitrootlogin|passwordauthentication|x11forwarding|maxauthtries|clientaliveinterval|clientalivecountmax)$/ { next }
    { print }
' "$config" >"$temp_file"
install -o root -g root -m 0644 "$temp_file" "$config"
rm -f -- "$temp_file"

if ! sshd -t; then
    cp -p -- "$backup" "$config"
    printf 'Error: sshd rejected the configuration; original restored.\n' >&2
    exit 1
fi
effective=$(sshd -T)
for setting in 'permitrootlogin no' 'passwordauthentication no' 'x11forwarding no' \
    'maxauthtries 3' 'clientaliveinterval 300' 'clientalivecountmax 2'; do
    if ! grep -qi "^${setting}$" <<<"$effective"; then
        cp -p -- "$backup" "$config"
        printf 'Error: effective sshd configuration does not contain "%s"; original restored.\n' "$setting" >&2
        exit 1
    fi
done
printf '\nConfiguration test: OK\n'

printf '\nReloading SSH service...\n'
if command -v systemctl >/dev/null 2>&1; then
    systemctl reload ssh 2>/dev/null || systemctl reload sshd
    printf '  ssh.service: Reloaded\n'
else
    service ssh reload
    printf '  ssh: Reloaded\n'
fi

printf '\nSSH hardened successfully.\n'
printf 'WARNING: Ensure key-based authentication is configured\n         before closing this session.\n'
