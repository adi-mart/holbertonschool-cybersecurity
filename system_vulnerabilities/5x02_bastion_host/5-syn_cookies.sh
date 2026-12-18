#!/bin/bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
HARDENING_CONFIG=${HARDENING_CONFIG:-/etc/sysctl.d/99-hardening.conf}
require_root

key=net.ipv4.tcp_syncookies
printf '=== Enabling SYN Cookies ===\n\nCurrent state:\n  %s = %s\n\nEnabling SYN cookies...\n' "$key" "$(sysctl -n "$key")"
persist_sysctls "$key" 1
printf '  %s = %s\n\nConfiguration saved to %s\n\nSYN flood protection: ENABLED\n' \
    "$key" "$(sysctl -n "$key")" "$HARDENING_CONFIG"
