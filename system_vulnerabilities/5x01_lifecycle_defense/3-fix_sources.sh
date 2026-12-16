#!/bin/bash
set -euo pipefail

printf '=== APT Sources Validation ===\n\n'
if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi
command -v apt-get >/dev/null 2>&1 || {
    printf 'Error: apt-get is unavailable.\n' >&2
    exit 127
}

main_entries=$(awk '!/^[[:space:]]*#/ && $1 == "deb" { n++ } END { print n+0 }' /etc/apt/sources.list 2>/dev/null || printf 0)
printf 'Checking main sources.list...\n'
printf '  %s active entries\n' "$main_entries"

temp_dir=$(mktemp -d)
trap 'rm -rf "$temp_dir"' EXIT
mkdir -p "$temp_dir/lists/partial" "$temp_dir/cache/archives/partial"
if apt-get update -o "Dir::State::lists=$temp_dir/lists" \
    -o "Dir::Cache=$temp_dir/cache" -o Debug::NoLocking=1 \
    >"$temp_dir/update.log" 2>&1; then
    printf '  All active sources are reachable.\n'
else
    printf '\nAPT update reported source errors; identifying source files...\n'
    failed_urls=$(awk '/^Err:/ { for (i = 1; i <= NF; i++) if ($i ~ /^https?:\/\//) print $i }' "$temp_dir/update.log" | sort -u)
    disabled=0
    while IFS= read -r failed_url; do
        [[ -n "$failed_url" ]] || continue
        matched=0
        for source_file in /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
            [[ -f "$source_file" ]] || continue
            if grep -Fq -- "$failed_url" "$source_file"; then
                urls=$(grep -Eo 'https?://[^[:space:]"]+' "$source_file" | sort -u)
                if [[ $(printf '%s\n' "$urls" | awk 'NF { n++ } END { print n+0 }') -ne 1 ]]; then
                    printf 'Error: %s contains multiple repository URLs; refusing to disable legitimate entries.\n' "$source_file" >&2
                    exit 1
                fi
                target="${source_file}.disabled"
                if [[ -e "$target" ]]; then
                    printf 'Error: destination already exists: %s\n' "$target" >&2
                    exit 1
                fi
                mv -- "$source_file" "$target"
                printf '  %s: INVALID (%s)\n    Action: Renamed to %s\n' \
                    "$(basename "$source_file")" "$failed_url" "$(basename "$target")"
                disabled=$((disabled + 1))
                matched=1
                break
            fi
        done
        if (( ! matched )); then
            printf 'Error: could not safely map failed repository %s to a single source file.\n' "$failed_url" >&2
            sed 's/^/  /' "$temp_dir/update.log" >&2
            exit 1
        fi
    done <<<"$failed_urls"
    if (( disabled == 0 )); then
        printf 'Error: APT failed, but no individual failing source could be safely identified.\n' >&2
        sed 's/^/  /' "$temp_dir/update.log" >&2
        exit 1
    fi
    printf '\nRunning apt update after disabling failed source(s)...\n'
    apt-get update
fi

valid=$((main_entries))
for source_file in /etc/apt/sources.list.d/*.list; do
    [[ -f "$source_file" ]] || continue
    count=$(awk '!/^[[:space:]]*#/ && $1 == "deb" { n++ } END { print n+0 }' "$source_file")
    valid=$((valid + count))
done
printf '\nSummary:\n  Valid sources: %s\n  Disabled sources: %s\n' "$valid" "${disabled:-0}"
