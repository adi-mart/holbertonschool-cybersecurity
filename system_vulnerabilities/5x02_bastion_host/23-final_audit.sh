#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
require_command lynis
report=${LYNIS_REPORT_FILE:-/var/log/lynis-report.dat}
output_dir=${HARDENING_LOG_DIR:-/var/log/hardening}

baseline=$(find "$output_dir" -maxdepth 1 -type f -name 'baseline-*.txt' -print 2>/dev/null | sort | tail -n 1)
[[ -n $baseline ]] || { printf 'Error: no saved baseline found in %s; run 0-lynis_baseline.sh first.\n' "$output_dir" >&2; exit 1; }

printf '=== Final Security Audit ===\n\nRunning Lynis audit...\n'
lynis audit system --quick --no-colors
[[ -r $report ]] || { printf 'Error: Lynis report is not readable: %s\n' "$report" >&2; exit 1; }
score=$(awk -F= '$1 == "hardening_index" { print $2; exit }' "$report")
tests=$(awk -F= '$1 == "tests_performed" { print $2; exit }' "$report")
warnings=$(awk -F= '$1 == "warning[]" { count++ } END { print count+0 }' "$report")
suggestions=$(awk -F= '$1 == "suggestion[]" { count++ } END { print count+0 }' "$report")
[[ -n $score && -n $tests ]] || { printf 'Error: Lynis report lacks required summary fields.\n' >&2; exit 1; }

base_score=$(awk -F': ' '$1 == "Hardening Index" { print $2; exit }' "$baseline")
base_warnings=$(awk -F': ' '$1 == "Warnings" { print $2; exit }' "$baseline")
base_suggestions=$(awk -F': ' '$1 == "Suggestions" { print $2; exit }' "$baseline")
[[ $base_score =~ ^[0-9]+$ && $base_warnings =~ ^[0-9]+$ && $base_suggestions =~ ^[0-9]+$ ]] || {
    printf 'Error: baseline summary is malformed: %s\n' "$baseline" >&2
    exit 1
}
score_delta=$((score - base_score))
warning_delta=$((base_warnings - warnings))
suggestion_delta=$((base_suggestions - suggestions))
printf '\nResults:\n  Hardening Index: %s\n  Tests Performed: %s\n  Warnings: %s\n  Suggestions: %s\n' \
    "$score" "$tests" "$warnings" "$suggestions"
printf '\nComparison with baseline:\n  Hardening Index: %s → %s (%+d points)\n' "$base_score" "$score" "$score_delta"
printf '  Warnings: %s → %s (%+d resolved)\n' "$base_warnings" "$warnings" "$warning_delta"
printf '  Suggestions: %s → %s (%+d resolved)\n' "$base_suggestions" "$suggestions" "$suggestion_delta"
printf '\nRemaining items:\n'
awk -F= '
    $1 == "warning[]" { printf "  [WARNING] %s\n", $2; n++ }
    $1 == "suggestion[]" { printf "  [SUGGESTION] %s\n", $2; n++ }
    END { if (n == 0) print "  None reported by Lynis." }
' "$report"
printf '\nSummary: Audit comparison complete. Review findings and validate changes before deployment.\n'
