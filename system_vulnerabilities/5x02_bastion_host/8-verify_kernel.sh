#!/bin/bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
HARDENING_CONFIG=${HARDENING_CONFIG:-/etc/sysctl.d/99-hardening.conf}
require_command sysctl

declare -A expected=(
    [net.ipv4.ip_forward]=0
    [net.ipv6.conf.all.forwarding]=0
    [net.ipv4.conf.all.accept_redirects]=0
    [net.ipv4.conf.default.accept_redirects]=0
    [net.ipv6.conf.all.accept_redirects]=0
    [net.ipv6.conf.default.accept_redirects]=0
    [net.ipv4.conf.all.send_redirects]=0
    [net.ipv4.conf.default.send_redirects]=0
    [net.ipv4.conf.all.rp_filter]=1
    [net.ipv4.conf.default.rp_filter]=1
    [net.ipv4.tcp_syncookies]=1
    [net.ipv4.conf.all.accept_source_route]=0
    [net.ipv4.conf.default.accept_source_route]=0
    [net.ipv6.conf.all.accept_source_route]=0
    [net.ipv6.conf.default.accept_source_route]=0
    [net.ipv4.icmp_echo_ignore_broadcasts]=1
    [net.ipv4.icmp_echo_ignore_all]=0
    [net.ipv4.icmp_ignore_bogus_error_responses]=1
)
passed=0
total=$((${#expected[@]} + 1))

printf '=== Kernel Hardening Verification ===\n\n'
check_group() {
    local heading=$1
    shift
    printf '%s:\n' "$heading"
    local key actual
    for key in "$@"; do
        actual=$(sysctl -n "$key" 2>/dev/null || printf 'UNAVAILABLE')
        if [[ $actual == "${expected[$key]}" ]]; then
            printf '  [PASS] %s = %s\n' "$key" "$actual"
            ((passed+=1))
        else
            printf '  [FAIL] %s = %s (expected %s)\n' "$key" "$actual" "${expected[$key]}"
        fi
    done
    printf '\n'
}

check_group 'IP Forwarding' net.ipv4.ip_forward net.ipv6.conf.all.forwarding
check_group 'ICMP Redirects' net.ipv4.conf.all.accept_redirects net.ipv4.conf.default.accept_redirects \
    net.ipv6.conf.all.accept_redirects net.ipv6.conf.default.accept_redirects \
    net.ipv4.conf.all.send_redirects net.ipv4.conf.default.send_redirects
check_group 'Reverse Path Filtering' net.ipv4.conf.all.rp_filter net.ipv4.conf.default.rp_filter
check_group 'SYN Cookies' net.ipv4.tcp_syncookies
check_group 'Source Routing' net.ipv4.conf.all.accept_source_route net.ipv4.conf.default.accept_source_route \
    net.ipv6.conf.all.accept_source_route net.ipv6.conf.default.accept_source_route
check_group 'ICMP Configuration' net.ipv4.icmp_echo_ignore_broadcasts net.ipv4.icmp_echo_ignore_all \
    net.ipv4.icmp_ignore_bogus_error_responses

printf 'Persistence Check:\n'
if [[ -f $HARDENING_CONFIG ]]; then
    printf '  [PASS] %s exists\n' "$HARDENING_CONFIG"
    ((passed+=1))
else
    printf '  [FAIL] %s is missing\n' "$HARDENING_CONFIG"
fi
printf '\nSummary: %s/%s checks passed\n' "$passed" "$total"
if ((passed == total)); then
    printf 'Kernel hardening: COMPLETE\n'
else
    printf 'Kernel hardening: INCOMPLETE\n'
    exit 1
fi
