#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
require_root

keys=(net.ipv4.ip_forward net.ipv6.conf.all.forwarding)
printf '=== Disabling IP Forwarding ===\n\nCurrent state:\n'
for key in "${keys[@]}"; do printf '  %s = %s\n' "$key" "$(sysctl -n "$key")"; done
printf '\nApplying changes...\n'
persist_sysctls net.ipv4.ip_forward 0 net.ipv6.conf.all.forwarding 0
printf '\nMaking persistent in %s...\n' "$HARDENING_CONFIG"
printf '\nVerification:\n'
for key in "${keys[@]}"; do
    value=$(sysctl -n "$key")
    printf '  %s: %s\n' "${key#net.ipv4.}" "$([[ $value == 0 ]] && echo DISABLED || echo ENABLED)"
done
