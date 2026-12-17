#!/bin/bash
set -euo pipefail

printf '=== Package Hold ===\n\n'
if (( $# != 2 )); then
    printf 'Usage: %s PACKAGE "REASON"\n' "$0" >&2
    exit 2
fi
package=$1
reason=$2
if [[ ! "$package" =~ ^[a-zA-Z0-9][a-zA-Z0-9+.-]*$ || -z "$reason" ]]; then
    printf 'Error: provide a valid package name and a non-empty reason.\n' >&2
    exit 2
fi
if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi
command -v apt-mark >/dev/null 2>&1 || {
    printf 'Error: apt-mark is unavailable.\n' >&2
    exit 127
}
version=$(dpkg-query -W -f='${Version}' "$package" 2>/dev/null) || {
    printf 'Error: package %s is not installed.\n' "$package" >&2
    exit 1
}
log=/var/log/package_holds.log
if [[ -L "$log" ]]; then
    printf 'Error: refusing to write through symlink %s.\n' "$log" >&2
    exit 1
elif [[ ! -e "$log" ]]; then
    install -o root -g root -m 0600 /dev/null "$log"
elif [[ ! -f "$log" ]]; then
    printf 'Error: %s exists and is not a regular file.\n' "$log" >&2
    exit 1
else
    chown root:root "$log"
    chmod 0600 "$log"
fi
safe_reason=${reason//$'\t'/ }
safe_reason=${safe_reason//$'\n'/ }
safe_reason=${safe_reason//$'\r'/ }
timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)

printf 'Package: %s\nCurrent version: %s\n\nPlacing hold...\n' "$package" "$version"
apt-mark hold "$package"
if ! apt-mark showhold | grep -Fxq "$package"; then
    printf 'Error: apt-mark did not confirm the hold.\n' >&2
    exit 1
fi

if ! {
    exec 9>>"$log"
    if command -v flock >/dev/null 2>&1; then
        flock -x 9
    fi
    printf '%s\t%s\t%s\t%s\n' "$timestamp" "$package" "$version" "$safe_reason" >&9
}; then
    apt-mark unhold "$package" >/dev/null 2>&1 || true
    printf 'Error: could not record the hold reason; attempted to remove the hold.\n' >&2
    exit 1
fi
chmod 0600 "$log"

printf '  apt-mark hold %s: Done\n\n' "$package"
printf 'Logging hold reason...\n  %s updated\n\n' "$log"
printf 'Hold verification:\n  %s set on hold.\n\n' "$package"
printf 'WARNING: This package will NOT receive automatic updates,\n'
printf '         including security updates. Review required within 30 days.\n\n'
printf 'Hold applied successfully.\n'
