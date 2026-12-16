#!/bin/bash
set -euo pipefail

printf '=== Vulnerable Service Removal ===\n\n'
printf 'Target: vsftpd (CVE-2011-2523 - verify package provenance separately)\n'
if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi
command -v ss >/dev/null 2>&1 || {
    printf 'Error: ss is required to verify that port 21 is no longer listening.\n' >&2
    exit 127
}

printf '\nStopping service...\n'
if command -v systemctl >/dev/null 2>&1; then
    systemctl stop vsftpd.service 2>/dev/null || true
else
    service vsftpd stop 2>/dev/null || true
fi
printf '  vsftpd.service: Stopped (if installed)\n'

printf '\nRemoving package...\n'
if dpkg-query -W -f='${db:Status-Status}' vsftpd 2>/dev/null | grep -qx installed; then
    apt-get purge -y vsftpd
else
    printf '  vsftpd: Not installed\n'
fi

printf '\nCleanup...\n'
for config in /etc/vsftpd.conf /etc/vsftpd.user_list; do
    if [[ -e "$config" ]]; then
        rm -- "$config"
        printf '  %s: Removed\n' "$config"
    else
        printf '  %s: Not present\n' "$config"
    fi
done

if dpkg-query -W -f='${db:Status-Status}' vsftpd 2>/dev/null | grep -qx installed; then
    printf 'Error: vsftpd remains installed.\n' >&2
    exit 1
fi
if ss -ltnH | awk '$4 ~ /:21$/ { found=1 } END { exit !found }'; then
    printf 'Error: port 21 is still listening; investigate the owning process.\n' >&2
    exit 1
fi

printf '\nVerification:\n  Package status: Not installed\n  Port 21: Not listening\n\n'
printf 'vsftpd removed successfully.\n'
printf 'Vulnerability CVE-2011-2523: REMEDIATED only if the vulnerable package was present and confirmed\n'
