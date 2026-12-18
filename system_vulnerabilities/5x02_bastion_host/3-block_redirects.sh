#!/bin/bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
HARDENING_CONFIG=${HARDENING_CONFIG:-/etc/sysctl.d/99-hardening.conf}
require_root

printf '=== Blocking ICMP Redirects ===\n\nDisabling redirect acceptance...\n'
persist_sysctls \
    net.ipv4.conf.all.accept_redirects 0 \
    net.ipv4.conf.default.accept_redirects 0 \
    net.ipv6.conf.all.accept_redirects 0 \
    net.ipv6.conf.default.accept_redirects 0
for key in net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects \
           net.ipv6.conf.all.accept_redirects net.ipv6.conf.default.accept_redirects; do
    printf '  %s = %s\n' "$key" "$(sysctl -n "$key")"
done
printf '\nDisabling redirect sending...\n'
persist_sysctls net.ipv4.conf.all.send_redirects 0 net.ipv4.conf.default.send_redirects 0
for key in net.ipv4.conf.all.send_redirects net.ipv4.conf.default.send_redirects; do
    printf '  %s = %s\n' "$key" "$(sysctl -n "$key")"
done
printf '\nConfiguration saved to %s\n\nICMP redirects: BLOCKED\n' "$HARDENING_CONFIG"
