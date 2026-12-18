#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
require_root

targets=(/usr/bin/mount /usr/bin/umount /usr/bin/newgrp /usr/local/bin/backup)
printf '=== SUID Neutralization ===\n\nPreserving essential SUID (DO NOT TOUCH):\n  /usr/bin/sudo\n  /usr/bin/passwd\n  /usr/bin/su\n\nRemoving SUID from non-essential binaries...\n'
found=()
for path in "${targets[@]}"; do
    [[ -f $path ]] || continue
    mode=$(stat -c '%a' "$path")
    if (( (8#$mode & 04000) != 0 )); then found+=("$path"); fi
done
if ((${#found[@]} == 0)); then
    printf '  No target binaries currently have SUID set.\n'
    exit 0
fi
if ! confirm 'Remove SUID from the listed non-essential targets?'; then
    printf 'Cancelled; no permissions were changed.\n'
    exit 0
fi
for path in "${found[@]}"; do
    chmod u-s "$path"
    label='not needed'
    [[ $path == /usr/local/bin/backup ]] && label='CUSTOM - HIGH RISK'
    printf '  %s: SUID removed (%s)\n' "$path" "$label"
done
printf '\nVerification:\n'
for path in /usr/bin/mount /usr/bin/umount; do
    if [[ -e $path ]]; then printf '  %s: %s\n' "$path" "$(stat -c '%A' "$path")"; fi
done
printf '\nRemoved SUID from %s target(s); audit the system again to confirm the new total.\n' "${#found[@]}"
