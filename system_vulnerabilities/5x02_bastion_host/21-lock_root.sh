#!/bin/bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
require_root
require_command sudo
require_command passwd
require_command sshd
require_command visudo

admin_user=${SUDO_USER:-}
[[ -n $admin_user && $admin_user != root ]] || {
    printf 'Error: run via sudo from a non-root administrator account to verify sudo access.\n' >&2
    exit 1
}
printf '=== Root Account Lockdown ===\n\nPre-flight checks:\n'
if ! sudo -l -U "$admin_user" >/dev/null 2>&1; then
    printf '  Current user has sudo: NO\nError: refusing to lock root without verified administrator sudo access.\n' >&2
    exit 1
fi
printf '  Current user has sudo: YES ✓\n'
if ! visudo -c >/dev/null 2>&1; then
    printf '  Sudo configuration valid: NO\nError: fix sudoers before proceeding.\n' >&2
    exit 1
fi
printf '  Sudo configuration valid: YES ✓\n'
permit_root=$(sshd -T 2>/dev/null | awk '$1 == "permitrootlogin" { print $2; exit }')
if [[ $permit_root != no ]]; then
    printf 'Error: SSH PermitRootLogin is not explicitly disabled (effective value: %s).\n' \
        "${permit_root:-unknown}" >&2
    exit 1
fi
if ! confirm 'Lock the root account password?'; then
    printf 'Cancelled; root account unchanged.\n'
    exit 0
fi

printf '\nLocking root account...\n'
passwd -l root
printf '  passwd -l root: Done\n\nVerification:\n'
if passwd -S root | awk '$2 == "L" || $2 == "LK" { found=1 } END { exit !found }'; then
    printf '  Root password: LOCKED (!) \n'
else
    printf 'Error: root password lock could not be verified.\n' >&2
    exit 1
fi
printf '  Root SSH login: Disabled (PermitRootLogin no)\n'
printf '  Sudo access for %s: configuration verified\n' "$admin_user"
printf '\nWARNING: Direct root password login is now impossible.\nAll administrative tasks must use sudo.\n'
