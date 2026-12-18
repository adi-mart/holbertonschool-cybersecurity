#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
require_root
require_command systemctl

declare -A descriptions=(
    [cups.service]='Printing - not needed on a web server'
    [avahi-daemon.service]='mDNS discovery - not needed on a web server'
    [bluetooth.service]='Bluetooth - not needed on a server'
)
found=()
printf '=== Service Minimization ===\n\nChecking for unnecessary services...\n'
for unit in "${!descriptions[@]}"; do
    if systemctl list-unit-files --type=service --no-legend "$unit" 2>/dev/null | grep -q "^${unit}"; then
        found+=("$unit")
    fi
done
printf '\nUnnecessary services found:\n'
if ((${#found[@]} == 0)); then
    printf '  None of the selected services are installed.\n'
else
    for unit in "${found[@]}"; do printf '  %s (%s)\n' "$unit" "${descriptions[$unit]}"; done
    if confirm 'Disable and stop the listed services?'; then
        printf '\nDisabling services...\n'
        for unit in "${found[@]}"; do
            systemctl disable --now "$unit"
            printf '  %s: Disabled and stopped\n' "$unit"
        done
    else
        printf 'Cancelled; services remain unchanged.\n'
    fi
fi

printf '\nEssential services status (informational; no service is started):\n'
for unit in ssh.service sshd.service apache2.service nginx.service; do
    if systemctl list-unit-files --type=service --no-legend "$unit" 2>/dev/null | grep -q "^${unit}"; then
        state=$(systemctl is-active "$unit" 2>/dev/null || true)
        printf '  %s: %s\n' "$unit" "${state:-inactive}"
    fi
done
printf '\nService review completed. Confirm required workloads before disabling anything.\n'
