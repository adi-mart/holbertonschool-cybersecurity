#!/bin/bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
require_root
require_command findmnt

printf '=== Hardening /tmp ===\n\nCurrent /tmp mount:\n'
findmnt --target /tmp -o SOURCE,TARGET,FSTYPE,OPTIONS
printf '\nThe tmpfs configuration can hide files currently in /tmp until unmounted.\n'
if ! confirm 'Persistently remount /tmp as tmpfs with noexec,nosuid,nodev?'; then
    printf 'Cancelled; no mount configuration was changed.\n'
    exit 0
fi

printf '\nApplying hardening options...\n\nMethod: Dedicated tmpfs mount\nAdding to /etc/fstab:\n  tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev 0 0\n'
ensure_fstab_entry /tmp 'tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev 0 0'
printf '\nMounting /tmp with restrictions...\n'
current_type=$(findmnt -n -o FSTYPE --target /tmp)
if mount_has_options /tmp noexec nosuid nodev; then
    printf '  Required mount options are already active.\n'
elif [[ $current_type == tmpfs ]]; then
    mount -o remount,noexec,nosuid,nodev /tmp
else
    mount -t tmpfs -o defaults,noexec,nosuid,nodev tmpfs /tmp
fi

printf '\nVerification:\n'
findmnt --target /tmp -o TARGET,OPTIONS
mount_has_options /tmp noexec nosuid nodev || {
    printf 'Error: /tmp is missing one or more required mount options.\n' >&2
    exit 1
}
printf '\n/tmp hardened successfully.\n'
