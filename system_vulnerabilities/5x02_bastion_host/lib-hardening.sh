#!/bin/bash

set -euo pipefail

HARDENING_CONFIG=${HARDENING_CONFIG:-/etc/sysctl.d/99-hardening.conf}

require_root() {
    if [[ ${EUID} -ne 0 ]]; then
        printf 'Error: run this script as root (for example, with sudo).\n' >&2
        exit 1
    fi
}

require_command() {
    if ! command -v "$1" >/dev/null 2>&1; then
        printf 'Error: required command not found: %s\n' "$1" >&2
        exit 127
    fi
}

confirm() {
    if [[ ${HARDENING_ASSUME_YES:-0} == 1 ]]; then
        return 0
    fi

    local answer
    read -r -p "${1:-Continue?} [y/N] " answer
    [[ $answer == [yY] || $answer == [yY][eE][sS] ]]
}

persist_sysctls() {
    local -a pairs=("$@")
    local config_dir temp key value escaped

    require_root
    require_command sysctl
    config_dir=$(dirname "$HARDENING_CONFIG")
    install -d -m 0755 "$config_dir"
    touch "$HARDENING_CONFIG"
    chmod 0644 "$HARDENING_CONFIG"
    chown root:root "$HARDENING_CONFIG"

    temp=$(mktemp "${HARDENING_CONFIG}.XXXXXX")
    cp -p "$HARDENING_CONFIG" "$temp"

    while (($#)); do
        key=$1
        value=$2
        shift 2
        escaped=${key//./\\.}
        if ! grep -Ev "^[[:space:]]*${escaped}[[:space:]]*=" "$temp" > "${temp}.next"; then
            : > "${temp}.next"
        fi
        mv "${temp}.next" "$temp"
        printf '%s = %s\n' "$key" "$value" >> "$temp"
    done

    for ((i = 0; i < ${#pairs[@]}; i += 2)); do
        key=${pairs[i]}
        value=${pairs[i + 1]}
        sysctl -w "$key=$value"
    done

    chmod 0644 "$temp"
    chown root:root "$temp"
    mv "$temp" "$HARDENING_CONFIG"
}

ensure_fstab_entry() {
    local target=$1 entry=$2 temp backup

    require_root
    [[ -e /etc/fstab ]] || { printf 'Error: /etc/fstab does not exist.\n' >&2; return 1; }
    if grep -Fqx "$entry" /etc/fstab; then
        return 0
    fi
    backup=$(mktemp /etc/fstab.hardening.XXXXXX)
    cp -a /etc/fstab "$backup"
    printf '  Backup saved to %s\n' "$backup"
    temp=$(mktemp /etc/fstab.XXXXXX)
    awk -v target="$target" '
        $0 ~ /^[[:space:]]*#/ { print; next }
        NF >= 2 && $2 == target { next }
        { print }
    ' /etc/fstab > "$temp"
    printf '%s\n' "$entry" >> "$temp"
    chmod --reference=/etc/fstab "$temp"
    chown --reference=/etc/fstab "$temp"
    mv "$temp" /etc/fstab
}

mount_has_options() {
    local target=$1
    shift
    local options
    options=$(findmnt -n -o OPTIONS --target "$target" 2>/dev/null) || return 1
    local option
    for option in "$@"; do
        [[ ,$options, == *,"$option",* ]] || return 1
    done
}
