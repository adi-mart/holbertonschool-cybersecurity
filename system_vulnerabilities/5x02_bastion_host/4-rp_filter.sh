#!/bin/bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
HARDENING_CONFIG=${HARDENING_CONFIG:-/etc/sysctl.d/99-hardening.conf}
require_root

printf '=== Enabling Reverse Path Filtering ===\n\nSetting strict mode (1) for all interfaces...\n'
persist_sysctls net.ipv4.conf.all.rp_filter 1 net.ipv4.conf.default.rp_filter 1
printf '  net.ipv4.conf.all.rp_filter = %s\n' "$(sysctl -n net.ipv4.conf.all.rp_filter)"
printf '  net.ipv4.conf.default.rp_filter = %s\n' "$(sysctl -n net.ipv4.conf.default.rp_filter)"
printf '\nConfiguration saved to %s\n\nReverse path filtering: STRICT MODE\nSpoofed packets will be dropped.\n' "$HARDENING_CONFIG"
