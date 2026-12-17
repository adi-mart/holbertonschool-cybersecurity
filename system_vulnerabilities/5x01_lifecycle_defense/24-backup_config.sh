#!/bin/bash
set -euo pipefail

printf '=== Configuration Backup ===\n\n'
if (( EUID != 0 )); then
    printf 'Error: run this script as root to preserve configuration ownership and modes.\n' >&2
    exit 1
fi
for command_name in tar sha256sum; do
    command -v "$command_name" >/dev/null 2>&1 || {
        printf 'Error: %s is unavailable.\n' "$command_name" >&2
        exit 127
    }
done

backup_dir=/var/backups
if [[ ! -d "$backup_dir" ]]; then
    install -d -o root -g root -m 0700 "$backup_dir"
fi
timestamp=$(date +%Y%m%d-%H%M%S)
archive="$backup_dir/patch-config-$timestamp.tar.gz"
if [[ -e "$archive" ]]; then
    printf 'Error: backup archive already exists: %s\n' "$archive" >&2
    exit 1
fi
file_list=$(mktemp)
trap 'rm -f "$file_list"' EXIT

printf 'Collecting configuration files...\n'
for path in \
    /etc/apt/apt.conf.d/20auto-upgrades \
    /etc/apt/apt.conf.d/50unattended-upgrades \
    /etc/apt/apt.conf.d/99local-package-blacklist \
    /etc/apt/sources.list \
    /var/log/package_holds.log; do
    if [[ -f "$path" ]]; then
        printf '  %s\n' "$path"
        printf '%s\n' "${path#/}" >>"$file_list"
    fi
done
for directory in \
    /etc/apt/sources.list.d \
    /etc/systemd/system/apt-daily.timer.d \
    /etc/systemd/system/apt-daily-upgrade.timer.d; do
    [[ -d "$directory" ]] || continue
    while IFS= read -r -d '' path; do
        [[ -f "$path" || -L "$path" ]] || continue
        printf '  %s\n' "$path"
        printf '%s\n' "${path#/}" >>"$file_list"
    done < <(find "$directory" -maxdepth 1 \( -type f -o -type l \) -print0)
done
if [[ ! -s "$file_list" ]]; then
    printf 'Error: no patch-management configuration files were found.\n' >&2
    exit 1
fi

printf '\nCreating archive...\n'
umask 077
tar -C / -czf "$archive" --files-from="$file_list"
chmod 0600 "$archive"
file_count=$(wc -l <"$file_list" | tr -d ' ')
archive_size=$(du -h "$archive" | awk '{ print $1 }')
checksum=$(sha256sum "$archive" | awk '{ print $1 }')
printf '  %s\n\n' "$archive"
printf 'Archive contents:\n  %s files, %s\n\n' "$file_count" "$archive_size"
printf 'SHA256: %s\n\n' "$checksum"
printf 'Backup complete. Archive permissions are restricted to root.\n'
