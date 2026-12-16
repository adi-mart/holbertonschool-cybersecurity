#!/bin/bash
set -euo pipefail

printf '=== Package Policy Analysis ===\n\n'
if (( $# != 1 )); then
    printf 'Usage: %s PACKAGE\n' "$0" >&2
    exit 2
fi
package=$1
if [[ ! "$package" =~ ^[a-zA-Z0-9][a-zA-Z0-9+.-]*$ ]]; then
    printf 'Error: invalid package name: %s\n' "$package" >&2
    exit 2
fi
command -v apt-cache >/dev/null 2>&1 || {
    printf 'Error: apt-cache is unavailable.\n' >&2
    exit 127
}

policy=$(apt-cache policy "$package") || {
    printf 'Error: apt-cache policy failed for %s.\n' "$package" >&2
    exit 1
}
installed=$(awk '/^[[:space:]]*Installed:/ { print $2 }' <<<"$policy")
candidate=$(awk '/^[[:space:]]*Candidate:/ { print $2 }' <<<"$policy")
[[ -n "$installed" ]] || installed='(not installed)'
[[ -n "$candidate" ]] || candidate='(none)'
printf 'Package: %s\nInstalled: %s\nCandidate: %s\n\n' "$package" "$installed" "$candidate"
printf 'Available versions:\n'
awk '/^[[:space:]]*Version table:/ { show=1; next } show { print "  " $0 }' <<<"$policy"

security_candidate=0
if [[ "$candidate" != "$installed" && "$candidate" != '(none)' ]] &&
    awk -v candidate="$candidate" '
        /^[[:space:]]*\*\*\*[[:space:]]/ { version=$2; next }
        /^[[:space:]]+[0-9][^[:space:]]*[[:space:]]+[0-9]+$/ { version=$1; next }
        version == candidate && tolower($0) ~ /security/ { found=1 }
        END { exit !found }
    ' <<<"$policy"; then
    security_candidate=1
fi
if (( security_candidate )); then
    printf '\nAnalysis:\n  Security update available: YES\n'
    printf '  Version delta: installed candidate differs; release count is not inferred\n'
    printf '  Recommendation: review and install candidate %s after confirming its source\n' "$candidate"
elif [[ "$candidate" == "$installed" ]]; then
    printf '\nAnalysis:\n  Security update available: not indicated by current policy\n'
    printf '  Recommendation: verify vendor advisories and configured security origins\n'
else
    printf '\nAnalysis:\n  Security update available: NO confirmed security candidate in the current policy\n'
    printf '  Recommendation: inspect configured APT sources and vendor advisories\n'
fi
