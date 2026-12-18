#!/bin/bash
set -euo pipefail
command -v dpkg-query >/dev/null 2>&1 || {
    printf 'Error: dpkg-query is required for this Debian/Ubuntu package audit.\n' >&2
    exit 127
}

check_package() {
    local package=$1 description=$2
    if dpkg-query -W -f='${db:Status-Abbrev}' "$package" 2>/dev/null | grep -q '^ii'; then
        printf '  [FOUND] %s (%s)\n' "$package" "$description"
        ((found+=1))
    fi
}

found=0
dev=0 network=0 remote=0
printf '=== Package Security Audit ===\n\nChecking for development tools...\n'
for item in 'gcc|GNU C Compiler' 'g++|GNU C++ Compiler' 'make|Build automation' 'gdb|Debugger'; do
    IFS='|' read -r package description <<< "$item"
    found=0
    check_package "$package" "$description"
    dev=$((dev + found))
done
printf '\nChecking for network tools...\n'
for item in 'netcat-openbsd|Network Swiss Army Knife' 'nmap|Network scanner' 'tcpdump|Packet capture'; do
    IFS='|' read -r package description <<< "$item"
    found=0
    check_package "$package" "$description"
    network=$((network + found))
done
printf '\nChecking for remote access tools...\n'
found=0
check_package telnet 'Insecure remote access'
remote=$found
printf '\nSummary:\n  Development tools: %s found\n  Network tools: %s found\n  Remote access: %s found\n' \
    "$dev" "$network" "$remote"
printf '\nRecommendation: Review and remove unnecessary packages.\n'
