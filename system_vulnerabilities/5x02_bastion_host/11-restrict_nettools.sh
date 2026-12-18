#!/bin/bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
require_root
require_command readlink
require_command stat

paths=()
declare -A seen=()
for binary in nc ncat nmap tcpdump; do
    path=$(command -v "$binary" 2>/dev/null || true)
    if [[ -n $path && -e $path ]]; then
        path=$(readlink -f "$path")
        if [[ -f $path && -z ${seen[$path]+set} ]]; then
            paths+=("$path")
            seen[$path]=1
        fi
    fi
done
if ((${#paths[@]} == 0)); then
    printf 'No matching network tool binaries found; nothing to change.\n'
    exit 0
fi
printf '=== Network Tools Restriction ===\n\nRestricting access (root only)...\n'
if ! confirm 'Set discovered network tool binaries to root:root mode 0750?'; then
    printf 'Cancelled; no permissions were changed.\n'
    exit 0
fi
for path in "${paths[@]}"; do
    old_mode=$(stat -c '%a' "$path")
    chown root:root "$path"
    chmod 0750 "$path"
    printf '  %s: 0750 (was %s)\n' "$path" "$old_mode"
done
printf '\nVerification:\n'
for path in "${paths[@]}"; do
    printf '  %s: %s %s:%s\n' "$path" "$(stat -c '%A' "$path")" \
        "$(stat -c '%U' "$path")" "$(stat -c '%G' "$path")"
done
printf '\nNetwork tools restricted to root.\nRegular users can no longer execute these binaries.\n'
