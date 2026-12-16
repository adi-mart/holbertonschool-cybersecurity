#!/bin/bash
set -uo pipefail

printf '=== APT/DPKG Diagnostic ===\n\n'
issues=0

lock_files=(
    /var/lib/dpkg/lock-frontend
    /var/lib/dpkg/lock
    /var/lib/apt/lists/lock
    /var/cache/apt/archives/lock
)
printf 'Lock files:\n'
for lock in "${lock_files[@]}"; do
    if [[ -e "$lock" ]]; then
        if command -v fuser >/dev/null 2>&1 && fuser "$lock" >/dev/null 2>&1; then
            printf '  %s: PRESENT (in use)\n' "$lock"
        else
            printf '  %s: PRESENT (possibly stale)\n' "$lock"
            issues=$((issues + 1))
        fi
    else
        printf '  %s: OK\n' "$lock"
    fi
done

printf '\nPackage states:\n'
if ! command -v dpkg-query >/dev/null 2>&1; then
    printf '  Error: dpkg-query is unavailable.\n' >&2
    exit 127
fi
package_states=$(dpkg-query -W -f='${db:Status-Status}\t${binary:Package}\n' 2>/dev/null) || {
    printf 'Error: could not read the dpkg package database.\n' >&2
    exit 1
}
half_configured=$(awk -F '\t' '$1 == "half-configured" { print $2 }' <<<"$package_states")
half_installed=$(awk -F '\t' '$1 == "half-installed" { print $2 }' <<<"$package_states")
config_files=$(awk -F '\t' '$1 == "config-files" { print $2 }' <<<"$package_states")
printf '  Half-configured: %s packages\n' "$(awk 'NF { n++ } END { print n+0 }' <<<"$half_configured")"
if [[ -n "$half_configured" ]]; then
    sed 's/^/    - /' <<<"$half_configured"
    issues=$((issues + 1))
fi
printf '  Half-installed: %s packages\n' "$(awk 'NF { n++ } END { print n+0 }' <<<"$half_installed")"
if [[ -n "$half_installed" ]]; then
    sed 's/^/    - /' <<<"$half_installed"
    issues=$((issues + 1))
fi
printf '  Config-files: %s packages\n' "$(awk 'NF { n++ } END { print n+0 }' <<<"$config_files")"

printf '\nAPT sources:\n'
source_files=(/etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources)
source_count=0
for source_file in "${source_files[@]}"; do
    [[ -f "$source_file" ]] || continue
    if [[ "$source_file" == *.sources ]]; then
        count=$(awk 'tolower($1) == "uris:" { n += NF - 1 } END { print n+0 }' "$source_file")
    else
        count=$(awk '!/^[[:space:]]*#/ && $1 == "deb" { n++ } END { print n+0 }' "$source_file")
    fi
    source_count=$((source_count + count))
done
printf '  Configured entries: %s\n' "$source_count"
if command -v apt-get >/dev/null 2>&1; then
    temp_dir=$(mktemp -d) || exit 1
    mkdir -p "$temp_dir/lists/partial" "$temp_dir/cache/archives/partial"
    if apt-get update -o "Dir::State::lists=$temp_dir/lists" \
        -o "Dir::Cache=$temp_dir/cache" -o Debug::NoLocking=1 \
        >"$temp_dir/update.log" 2>&1; then
        printf '  Valid: %s\n  Invalid or unreachable: 0\n' "$source_count"
    else
        printf '  Valid: undetermined\n  Invalid or unreachable: at least 1 (see APT errors)\n'
        sed 's/^/    /' "$temp_dir/update.log"
        issues=$((issues + 1))
    fi
    rm -rf "$temp_dir"
else
    printf '  Repository check: not run (apt-get unavailable)\n'
fi

printf '\nLast APT operation: '
if [[ -f /var/log/dpkg.log ]]; then
    last_operation=$(grep -E ' (startup|status) ' /var/log/dpkg.log | tail -n 1 || true)
    if [[ -n "$last_operation" ]]; then
        printf '%s\n' "$last_operation"
    else
        printf 'Unknown (no dpkg activity recorded)\n'
    fi
else
    printf 'Unknown (dpkg log unavailable)\n'
fi

audit_output=$(dpkg --audit 2>&1)
pending_updates=$(find /var/lib/dpkg/updates -maxdepth 1 -type f -print -quit 2>/dev/null)
apt_check_output=''
if command -v apt-get >/dev/null 2>&1; then
    apt-get check >/dev/null 2>&1 || apt_check_output='apt-get check reports dependency problems'
fi
if [[ -n "$audit_output" || -n "$pending_updates" ]]; then
    printf '\nDPKG database: INCONSISTENT\nAction required: YES\n'
    printf 'Interrupted operation: YES\n'
    [[ -z "$audit_output" ]] || sed 's/^/  /' <<<"$audit_output"
elif [[ -n "$apt_check_output" ]]; then
    printf '\nDPKG database: INCONSISTENT\nAction required: YES\n'
    printf 'Interrupted operation: not detected\n  %s\n' "$apt_check_output"
else
    printf '\nDPKG database: CONSISTENT\n'
    if (( issues > 0 )); then
        printf 'Action required: YES\n'
    else
        printf 'Action required: NO\n'
    fi
fi
