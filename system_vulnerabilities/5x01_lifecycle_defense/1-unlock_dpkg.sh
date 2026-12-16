#!/bin/bash
set -euo pipefail

printf '=== DPKG Unlock Procedure ===\n\n'

if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi
command -v pgrep >/dev/null 2>&1 || {
    printf 'Error: pgrep is required to safely check active package processes.\n' >&2
    exit 127
}

lock_held() {
    if command -v fuser >/dev/null 2>&1; then
        fuser -s "$1" 2>/dev/null
    elif command -v lsof >/dev/null 2>&1; then
        lsof -t "$1" >/dev/null 2>&1
    else
        printf 'Error: install fuser or lsof to verify lock ownership safely.\n' >&2
        return 2
    fi
}

printf 'Checking for active package operations...\n'
active=0
for process in apt apt-get dpkg dpkg-deb unattended-upgrade apt.systemd.daily; do
    pids=$(pgrep -x "$process" 2>/dev/null || true)
    if [[ -n "$pids" ]]; then
        printf '  %s processes: %s\n' "$process" "$(tr '\n' ' ' <<<"$pids")"
        active=1
    fi
done
(( active )) || printf '  apt processes: None\n  dpkg processes: None\n'
if (( active )); then
    printf 'Refusing to remove locks while package operations are running.\n' >&2
    exit 1
fi

lock_files=(
    /var/lib/dpkg/lock-frontend
    /var/lib/dpkg/lock
    /var/lib/apt/lists/lock
    /var/cache/apt/archives/lock
)
for lock in "${lock_files[@]}"; do
    if [[ -e "$lock" ]]; then
        if lock_held "$lock"; then
            printf 'Error: %s is held by a process; refusing to remove it.\n' "$lock" >&2
            exit 1
        else
            status=$?
            if (( status == 2 )); then
                exit 1
            fi
        fi
    fi
done

printf '\nRemoving stale lock files...\n'
for lock in "${lock_files[@]}"; do
    if [[ -e "$lock" ]]; then
        rm -- "$lock"
        printf '  %s: Removed\n' "$lock"
    else
        printf '  %s: Not present\n' "$lock"
    fi
done

printf '\nVerification:\n'
for lock in "${lock_files[@]}"; do
    if [[ -e "$lock" ]]; then
        if lock_held "$lock"; then
            printf '  Package operations: LOCKED (%s is held)\n' "$lock"
            exit 1
        else
            status=$?
            if (( status == 2 )); then
                exit 1
            fi
        fi
    fi
done
printf '  Package operations: UNLOCKED\n\n'
printf 'DPKG unlocked successfully.\n'
