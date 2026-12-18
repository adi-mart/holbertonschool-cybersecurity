#!/bin/bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
HARDENING_CONFIG=${HARDENING_CONFIG:-/etc/sysctl.d/99-hardening.conf}
require_root

printf '=== Blocking Source Routing ===\n\nDisabling source route acceptance...\n'
persist_sysctls \
    net.ipv4.conf.all.accept_source_route 0 \
    net.ipv4.conf.default.accept_source_route 0 \
    net.ipv6.conf.all.accept_source_route 0 \
    net.ipv6.conf.default.accept_source_route 0
for key in net.ipv4.conf.all.accept_source_route net.ipv4.conf.default.accept_source_route \
           net.ipv6.conf.all.accept_source_route net.ipv6.conf.default.accept_source_route; do
    printf '  %s = %s\n' "$key" "$(sysctl -n "$key")"
done
printf '\nConfiguration saved to %s\n\nSource-routed packets: BLOCKED\n' "$HARDENING_CONFIG"
