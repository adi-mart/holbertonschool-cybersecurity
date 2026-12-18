#!/bin/bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
require_root
require_command findmnt

printf '=== Hardening /var/tmp and /dev/shm ===\n\n'
for target in /var/tmp /dev/shm; do
    [[ -d $target ]] || { printf 'Error: required directory is missing: %s\n' "$target" >&2; exit 1; }
done
mount_has_options /tmp noexec nosuid nodev || {
    printf 'Error: harden /tmp first so /var/tmp can inherit its restrictions.\n' >&2
    exit 1
}
[[ $(findmnt -n -o FSTYPE --target /dev/shm) == tmpfs ]] || {
    printf 'Error: /dev/shm is not a tmpfs mount; refusing to alter its configuration.\n' >&2
    exit 1
}
printf 'Hardening /var/tmp...\n  Bind mount to /tmp (inherits restrictions)\n'
printf 'Hardening /dev/shm...\n  Current: '
findmnt -n -o FSTYPE,OPTIONS --target /dev/shm
if ! confirm 'Persistently apply noexec,nosuid,nodev to /var/tmp and /dev/shm?'; then
    printf 'Cancelled; no mount configuration was changed.\n'
    exit 0
fi

ensure_fstab_entry /var/tmp '/tmp /var/tmp none bind,noexec,nosuid,nodev 0 0'
printf '  Added /var/tmp entry to /etc/fstab\n'
ensure_fstab_entry /dev/shm 'tmpfs /dev/shm tmpfs defaults,noexec,nosuid,nodev 0 0'
printf '  Added /dev/shm entry to /etc/fstab\n\nRemounting...\n'

if ! mount_has_options /var/tmp noexec nosuid nodev; then
    mount --bind /tmp /var/tmp
    mount -o remount,bind,noexec,nosuid,nodev /var/tmp
fi
if ! mount_has_options /dev/shm noexec nosuid nodev; then
    mount -o remount,noexec,nosuid,nodev /dev/shm
fi

printf '\nVerification:\n'
for target in /var/tmp /dev/shm; do
    printf '  %s: ' "$target"
    findmnt -n -o OPTIONS --target "$target"
    mount_has_options "$target" noexec nosuid nodev || {
        printf 'Error: required restrictions are not active on %s.\n' "$target" >&2
        exit 1
    }
done
printf '\nAll temporary directories hardened.\n'
