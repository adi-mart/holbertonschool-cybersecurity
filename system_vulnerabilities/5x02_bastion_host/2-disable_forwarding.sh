#!/bin/bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
HARDENING_CONFIG=${HARDENING_CONFIG:-/etc/sysctl.d/99-hardening.conf}
require_root

keys=(net.ipv4.ip_forward net.ipv6.conf.all.forwarding)
printf '=== Disabling IP Forwarding ===\n\nCurrent state:\n'
for key in "${keys[@]}"; do printf '  %s = %s\n' "$key" "$(sysctl -n "$key")"; done
printf '\nApplying changes...\n'
persist_sysctls net.ipv4.ip_forward 0 net.ipv6.conf.all.forwarding 0
printf '\nMaking persistent in %s...\n' "$HARDENING_CONFIG"
printf '\nVerification:\n'
printf '  IPv4 forwarding: %s\n' "$([[ $(sysctl -n net.ipv4.ip_forward) == 0 ]] && echo DISABLED || echo ENABLED)"
printf '  IPv6 forwarding: %s\n' "$([[ $(sysctl -n net.ipv6.conf.all.forwarding) == 0 ]] && echo DISABLED || echo ENABLED)"
