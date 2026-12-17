#!/bin/bash
set -euo pipefail

printf '=== Update Regression Analysis ===\n\n'
if (( $# != 1 )); then
    printf 'Usage: %s "YYYY-MM-DD HH:MM"\n' "$0" >&2
    exit 2
fi
error_time=$1
if [[ ! "$error_time" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}\ [0-9]{2}:[0-9]{2}$ ]]; then
    printf 'Error: timestamp must use YYYY-MM-DD HH:MM.\n' >&2
    exit 2
fi
error_epoch=$(date -d "$error_time" +%s 2>/dev/null) || {
    printf 'Error: invalid timestamp: %s\n' "$error_time" >&2
    exit 2
}
start_epoch=$((error_epoch - 86400))
start_time=$(date -d "@$start_epoch" '+%Y-%m-%d %H:%M:%S')
end_time="${error_time}:00"
temp_log=$(mktemp)
updates="${temp_log}.updates"
package_list="${updates}.packages"
trap 'rm -f "$temp_log" "$updates" "$package_list"' EXIT
found_log=0
for logfile in /var/log/dpkg.log*; do
    [[ -f "$logfile" ]] || continue
    found_log=1
    case "$logfile" in
        *.gz) gzip -cd -- "$logfile" >>"$temp_log" ;;
        *) cat -- "$logfile" >>"$temp_log" ;;
    esac
done
if (( ! found_log )); then
    printf 'Error: no dpkg logs found under /var/log.\n' >&2
    exit 1
fi

printf 'Searching for updates before: %s\n\n' "$error_time"
awk -v start="$start_time" -v end="$end_time" '
    $3 == "upgrade" {
        timestamp=$1 " " $2
        if (timestamp >= start && timestamp <= end) {
            package=$4
            sub(/:.*/, "", package)
            print timestamp "\t" package "\t" $5 "\t" $6
        }
    }
' "$temp_log" | sort -k1,2 >"$updates"
if [[ ! -s "$updates" ]]; then
    printf 'No package upgrades were found in the 24 hours before the supplied timestamp.\n'
    exit 1
fi

printf 'Updates in the last 24 hours:\n'
while IFS=$'\t' read -r timestamp package previous current; do
    printf '  %s  %s %s -> %s\n' "$timestamp" "$package" "$previous" "$current"
done <"$updates"

candidate=$(awk -F '\t' '
    tolower($2) ~ /(curl|ssl|tls|certificate|ca-certificates|gnutls)/ { row=$0 }
    END { print row }
' "$updates")
if [[ -z "$candidate" ]]; then
    printf '\nNo SSL/TLS-related package update was found; no culprit can be selected from these logs.\n'
    exit 1
fi
IFS=$'\t' read -r candidate_time candidate_package candidate_previous candidate_current <<<"$candidate"
last_upgrade_time=$(tail -n 1 "$updates" | cut -f1)
cut -f2 "$updates" | sort -u >"$package_list"
completed_time=$(awk -F '\t' -v start="$start_time" -v end="$end_time" '
    FNR == NR { packages[$1]=1; next }
    $3 == "status" && $4 == "installed" {
        package=$5
        sub(/:.*/, "", package)
        timestamp=$1 " " $2
        if ((package in packages) && timestamp >= start && timestamp <= end && timestamp > latest) {
            latest=timestamp
        }
    }
    END { print latest }
' "$package_list" "$temp_log")
[[ -n "$completed_time" ]] || completed_time=$last_upgrade_time
completed_epoch=$(date -d "$completed_time" +%s)
delta_minutes=$(((error_epoch - completed_epoch) / 60))

printf '\nTimeline analysis:\n'
printf '  Updates completed: %s\n' "$completed_time"
printf '  Error first seen: %s\n' "$error_time"
printf '  Delta: %s minutes\n' "$delta_minutes"
printf '\nMost likely SSL/TLS-related update candidate:\n'
printf '  PACKAGE: %s\n' "$candidate_package"
printf '  REASON: SSL/TLS-related package updated closest to the error window\n'
printf '  PREVIOUS: %s\n' "$candidate_previous"
printf '  CURRENT: %s\n' "$candidate_current"
printf '\nCorrelation is not proof of causation; verify the application and package logs.\n'
