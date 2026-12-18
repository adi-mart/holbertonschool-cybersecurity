#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"

require_command lynis
report=${LYNIS_REPORT_FILE:-/var/log/lynis-report.dat}
output_dir=${HARDENING_LOG_DIR:-/var/log/hardening}

printf 'Running Lynis audit...\n\n'
lynis audit system --quick --no-colors
[[ -r $report ]] || { printf 'Error: Lynis report is not readable: %s\n' "$report" >&2; exit 1; }

score=$(awk -F= '$1 == "hardening_index" { print $2; exit }' "$report")
tests=$(awk -F= '$1 == "tests_performed" { print $2; exit }' "$report")
warnings=$(awk -F= '$1 == "warning[]" { count++ } END { print count+0 }' "$report")
suggestions=$(awk -F= '$1 == "suggestion[]" { count++ } END { print count+0 }' "$report")
[[ -n $score && -n $tests ]] || { printf 'Error: Lynis report is missing score or test count.\n' >&2; exit 1; }

require_root
install -d -m 0750 "$output_dir"
baseline="$output_dir/baseline-$(date +%Y%m%d).txt"
{
    printf 'Lynis baseline audit: %s\n' "$(date --iso-8601=seconds)"
    printf 'Hardening Index: %s\nTests Performed: %s\nWarnings: %s\nSuggestions: %s\n' \
        "$score" "$tests" "$warnings" "$suggestions"
    printf '\nCritical Findings:\n'
    awk -F= '$1 == "warning[]" { printf "  [WARNING] %s\n", $2 }' "$report"
    awk -F= '$1 == "suggestion[]" { printf "  [SUGGESTION] %s\n", $2 }' "$report"
} > "$baseline"
chmod 0640 "$baseline"

printf 'Hardening Index: %s\nTests Performed: %s\nWarnings: %s\nSuggestions: %s\n' \
    "$score" "$tests" "$warnings" "$suggestions"
printf '\nCritical Findings:\n'
awk -F= '$1 == "warning[]" { printf "  [WARNING] %s\n", $2 }' "$report"
printf '\nBaseline saved to: %s\n' "$baseline"
