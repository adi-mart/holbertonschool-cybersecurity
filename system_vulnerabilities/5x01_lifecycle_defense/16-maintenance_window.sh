#!/bin/bash
set -euo pipefail

printf '=== Maintenance Window Configuration ===\n\n'
if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi
command -v systemctl >/dev/null 2>&1 || {
    printf 'Error: systemctl is unavailable.\n' >&2
    exit 127
}

daily_dir=/etc/systemd/system/apt-daily.timer.d
upgrade_dir=/etc/systemd/system/apt-daily-upgrade.timer.d
install -d -m 0755 "$daily_dir" "$upgrade_dir"
cat >"$daily_dir/99-maintenance-window.conf" <<'UNIT'
[Timer]
OnCalendar=
OnCalendar=*-*-* 02:00
RandomizedDelaySec=30min
UNIT
cat >"$upgrade_dir/99-maintenance-window.conf" <<'UNIT'
[Timer]
OnCalendar=
OnCalendar=*-*-* 03:00
RandomizedDelaySec=60min
UNIT
chmod 0644 "$daily_dir/99-maintenance-window.conf" "$upgrade_dir/99-maintenance-window.conf"

printf 'Configuring systemd timer overrides...\n\n'
printf 'apt-daily.timer:\n  OnCalendar: *-*-* 02:00\n  RandomizedDelaySec: 30min\n\n'
printf 'apt-daily-upgrade.timer:\n  OnCalendar: *-*-* 03:00\n  RandomizedDelaySec: 60min\n\n'
printf 'Timer configuration:\n  Package list update: 02:00-02:30\n  Package installation: 03:00-04:00\n\n'
printf 'Reloading systemd...\n'
systemctl daemon-reload
systemctl restart apt-daily.timer apt-daily-upgrade.timer
systemctl list-timers apt-daily.timer apt-daily-upgrade.timer --no-pager
printf '\nMaintenance window configured.\n'
