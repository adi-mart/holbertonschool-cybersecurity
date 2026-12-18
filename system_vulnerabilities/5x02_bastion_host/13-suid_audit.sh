#!/bin/bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
require_root
require_command find
require_command sort
require_command stat

output_dir=${HARDENING_LOG_DIR:-/var/log/hardening}
report=${SUID_REPORT_FILE:-$output_dir/suid_audit.txt}
install -d -m 0750 "$output_dir"
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT

find / -perm -4000 -type f \
    ! -path '/proc/*' ! -path '/sys/*' ! -path '/dev/*' ! -path '/run/*' -print \
    -o \( -path /proc -o -path /sys -o -path /dev -o -path /run \) -prune \
    -o -perm -2000 -type f \
    ! -path '/proc/*' ! -path '/sys/*' ! -path '/dev/*' ! -path '/run/*' -print |
    sort -u > "$tmp"
suid_count=0
sgid_count=0
unknown_count=0

{
    printf '=== SUID/SGID Binary Audit ===\n\nSUID binaries (run as owner):\n'
    while IFS= read -r path; do
        mode=$(stat -c '%a' "$path")
        owner=$(stat -c '%U' "$path")
        if (( (8#$mode & 04000) != 0 )); then
            ((suid_count+=1))
            case "$path" in
                /usr/bin/sudo|/usr/bin/passwd|/usr/bin/chsh) status='KNOWN SAFE' ;;
                /usr/bin/newgrp|/usr/bin/mount|/usr/bin/umount) status='REVIEW NEEDED' ;;
                *) status='UNKNOWN - HIGH RISK'; ((unknown_count+=1)) ;;
            esac
            printf '  %-30s %-10s %s\n' "$path" "$owner" "$status"
        fi
    done < "$tmp"
    printf '\nSGID binaries (run as group):\n'
    while IFS= read -r path; do
        mode=$(stat -c '%a' "$path")
        group=$(stat -c '%G' "$path")
        if (( (8#$mode & 02000) != 0 )); then
            ((sgid_count+=1))
            case "$path" in
                /usr/bin/ssh-agent|/usr/bin/wall) status='REVIEW NEEDED' ;;
                *) status='REVIEW NEEDED' ;;
            esac
            printf '  %-30s %-10s %s\n' "$path" "$group" "$status"
        fi
    done < "$tmp"
    printf '\nSummary:\n  Total SUID: %s\n  Total SGID: %s\n  Unknown/Custom: %s (requires investigation)\n' \
        "$suid_count" "$sgid_count" "$unknown_count"
} > "$report"
chmod 0640 "$report"
cat "$report"
printf '\nFull report saved to: %s\n' "$report"
