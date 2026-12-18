#!/bin/bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
require_command findmnt
require_command mktemp
failed=0

printf '=== Filesystem Hardening Verification ===\n\n'
for target in /tmp /var/tmp /dev/shm; do
    printf 'Testing %s restrictions:\n' "$target"
    test_file=$(mktemp "$target/.hardening-exec-test.XXXXXX")
    printf '#!/bin/sh\nexit 0\n' > "$test_file"
    chmod 0700 "$test_file"
    printf '  Creating test script... Done\n  Attempting execution... '
    if "$test_file" >/dev/null 2>&1; then
        printf 'ALLOWED (FAIL)\n'
        ((failed+=1))
    else
        printf 'BLOCKED ✓\n'
    fi
    rm -f "$test_file"
    printf '  Cleanup... Done\n\n'
done

printf 'Mount options verified:\n'
for target in /tmp /var/tmp /dev/shm; do
    if mount_has_options "$target" noexec nosuid nodev; then
        printf '  %s: noexec,nosuid,nodev ✓\n' "$target"
    else
        printf '  %s: REQUIRED OPTIONS MISSING\n' "$target"
        ((failed+=1))
    fi
done
if ((failed == 0)); then
    printf '\nAll filesystem restrictions: ACTIVE\n'
else
    printf '\nFilesystem verification failed: %s check(s) did not pass.\n' "$failed" >&2
    exit 1
fi
