#!/usr/bin/env bash
set -euo pipefail

report_binary() {
    local path=$1 risk=$2 permissions
    if [[ ! -e $path ]]; then
        printf '  %s: NOT INSTALLED\n' "$path"
        return
    fi
    permissions=$(stat -c '%A' "$path")
    if [[ $permissions == *s* || $permissions == *S* ]]; then
        printf '  %s: %s (WARNING: SUID/SGID bit set; review immediately)\n' "$path" "$permissions"
    elif [[ -n $risk ]]; then
        printf '  %s: %s (WARNING: %s)\n' "$path" "$permissions" "$risk"
    else
        printf '  %s: %s (OK)\n' "$path" "$permissions"
    fi
}

printf '=== Living off the Land Binaries Audit ===\n\nChecking GTFOBins candidates...\n\nFile Readers (can read sensitive files):\n'
report_binary /usr/bin/cat ''
report_binary /usr/bin/less ''
report_binary /usr/bin/vim 'Can escape to shell'
printf '\nShell Escapes:\n'
report_binary /usr/bin/python3 'Can spawn shells'
report_binary /usr/bin/perl 'Can spawn shells'
report_binary /usr/bin/awk ''
printf '\nNetwork Tools:\n'
report_binary /usr/bin/wget 'Can download payloads'
report_binary /usr/bin/curl 'Can download payloads'
printf '\nNote: These binaries are legitimate but should be monitored.\nSee https://gtfobins.github.io/ for abuse techniques.\n'
