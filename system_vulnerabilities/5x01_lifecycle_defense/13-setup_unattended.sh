#!/bin/bash
set -euo pipefail

printf '=== Unattended-Upgrades Setup ===\n\n'
if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi
if ! dpkg-query -W -f='${db:Status-Status}' unattended-upgrades 2>/dev/null | grep -qx installed; then
    printf 'Error: unattended-upgrades is not installed; install it before running this setup.\n' >&2
    exit 1
fi

config=/etc/apt/apt.conf.d/20auto-upgrades
if [[ -f "$config" ]]; then
    cp -p -- "$config" "${config}.backup.$(date +%Y%m%d%H%M%S)"
fi
cat >"$config" <<'APT'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::Download-Upgradeable-Packages "1";
APT::Periodic::AutocleanInterval "7";
APT
chmod 0644 "$config"

printf 'Configuring %s...\n' "$config"
sed 's/^/  /' "$config"
printf '\nEnabling systemd timers...\n'
systemctl enable --now apt-daily.timer apt-daily-upgrade.timer
printf '  apt-daily.timer: Enabled\n  apt-daily-upgrade.timer: Enabled\n'

systemctl is-enabled --quiet apt-daily.timer
systemctl is-enabled --quiet apt-daily-upgrade.timer
if ! unattended-upgrade --dry-run --debug >/dev/null 2>&1; then
    printf 'Error: unattended-upgrades dry-run failed; inspect system logs.\n' >&2
    exit 1
fi
printf '\nVerification:\n  Unattended-upgrades: ACTIVE (configured; dry-run succeeded)\n'
systemctl list-timers apt-daily.timer apt-daily-upgrade.timer --no-pager
printf '\nBasic setup complete.\n'
