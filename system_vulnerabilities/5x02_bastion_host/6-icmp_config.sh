#!/bin/bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
HARDENING_CONFIG=${HARDENING_CONFIG:-/etc/sysctl.d/99-hardening.conf}
require_root

printf '=== ICMP Configuration ===\n\nDisabling broadcast ping response (Smurf prevention)...\n'
persist_sysctls \
    net.ipv4.icmp_echo_ignore_broadcasts 1 \
    net.ipv4.icmp_echo_ignore_all 0 \
    net.ipv4.icmp_ignore_bogus_error_responses 1
printf '  net.ipv4.icmp_echo_ignore_broadcasts = %s\n' "$(sysctl -n net.ipv4.icmp_echo_ignore_broadcasts)"
printf '\nKeeping unicast ping enabled for diagnostics.\n  net.ipv4.icmp_echo_ignore_all = %s\n' \
    "$(sysctl -n net.ipv4.icmp_echo_ignore_all)"
printf '\nIgnoring bogus ICMP error responses...\n  net.ipv4.icmp_ignore_bogus_error_responses = %s\n' \
    "$(sysctl -n net.ipv4.icmp_ignore_bogus_error_responses)"
printf '\nConfiguration saved to %s\n\nBroadcast ping: DISABLED\nUnicast ping: ENABLED\n' "$HARDENING_CONFIG"
