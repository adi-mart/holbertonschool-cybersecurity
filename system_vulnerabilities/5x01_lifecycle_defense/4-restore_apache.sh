#!/bin/bash
set -euo pipefail

printf '=== Apache Recovery ===\n\n'
if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi
command -v apache2ctl >/dev/null 2>&1 || {
    printf 'Error: apache2ctl is unavailable; Apache may not be installed.\n' >&2
    exit 127
}

printf 'Configuration test...\n'
apache2ctl -t
printf '  Syntax: OK\n'
printf '  Modules loaded:'
apache2ctl -M 2>/dev/null | awk '/_module/ { gsub(/_module/, "", $1); printf "%s%s", (n++ ? ", " : " "), $1 } END { print "" }'

printf '\nStarting Apache service...\n'
if command -v systemctl >/dev/null 2>&1; then
    systemctl start apache2
    systemctl is-active --quiet apache2 || {
        printf 'Error: apache2.service is not active after start.\n' >&2
        exit 1
    }
    printf '  apache2.service: Started\n'
else
    service apache2 start
    printf '  apache2: Started\n'
fi

printf '\nHealth check...\n'
command -v curl >/dev/null 2>&1 || {
    printf 'Error: curl is required for the local HTTP health check.\n' >&2
    exit 127
}
printf '  curl localhost/: checking HTTP health\n'
response=$(curl --silent --show-error --output /dev/null --write-out '%{http_code} %{time_total}' \
    --max-time 10 http://localhost/) || {
    printf 'Error: Apache did not serve a successful local HTTP request.\n' >&2
    exit 1
}
status=${response%% *}
time_seconds=${response#* }
[[ "$status" == 200 ]] || {
    printf 'Error: HTTP GET / returned %s (expected 200).\n' "$status" >&2
    exit 1
}
time_ms=$(awk -v seconds="$time_seconds" 'BEGIN { printf "%.0f", seconds * 1000 }')
printf '  HTTP GET /: %s OK\n  Response time: %sms\n\n' "$status" "$time_ms"
printf 'Apache restored successfully.\n'
if command -v systemctl >/dev/null 2>&1; then
    systemctl show apache2 --property=ActiveEnterTimestamp --value 2>/dev/null || true
fi
