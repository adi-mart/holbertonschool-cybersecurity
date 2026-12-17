#!/bin/bash
set -euo pipefail

printf '=== Package Rollback ===\n\n'
if (( $# != 2 )); then
    printf 'Usage: %s PACKAGE VERSION\n' "$0" >&2
    exit 2
fi
package=${1}; version=${2}
if [[ ! "$package" =~ ^[a-zA-Z0-9][a-zA-Z0-9+.-]*$ ||
    ! "$version" =~ ^[a-zA-Z0-9][a-zA-Z0-9.+:~_-]*$ ]]; then
    printf 'Error: invalid package name or version.\n' >&2
    exit 2
fi
if (( EUID != 0 )); then
    printf 'Error: run this script as root.\n' >&2
    exit 1
fi
for command_name in apt-cache apt-get apt-mark dpkg-query tar; do
    command -v "$command_name" >/dev/null 2>&1 || {
        printf 'Error: %s is unavailable.\n' "$command_name" >&2
        exit 127
    }
done

current_version=$(dpkg-query -W -f='${Version}' "$package" 2>/dev/null) || {
    printf 'Error: package %s is not installed.\n' "$package" >&2
    exit 1
}
printf 'Target: %s\nCurrent: %s\nRollback to: %s\n\n' "$package" "$current_version" "$version"
printf 'Checking version availability...\n'
available_versions=$(apt-cache madison "$package") || {
    printf 'Error: apt-cache could not list versions for %s.\n' "$package" >&2
    exit 1
}
if ! awk -F '|' -v requested="$version" '
    {
        candidate=$2
        gsub(/^[[:space:]]+|[[:space:]]+$/, "", candidate)
        if (candidate == requested) found=1
    }
    END { exit !found }
' <<<"$available_versions"; then
    printf 'Error: version %s is not available in the configured APT cache.\n' "$version" >&2
    exit 1
fi
printf '  Version %s found in apt cache.\n' "$version"

simulation=$(apt-get -s install --no-remove --allow-downgrades "$package=$version") || {
    printf 'Error: APT simulation failed; no packages were changed.\n' >&2
    exit 1
}
if grep -q '^Remv ' <<<"$simulation"; then
    printf 'Error: rollback would remove packages; refusing to proceed.\n' >&2
    grep '^Remv ' <<<"$simulation" >&2
    exit 1
fi

backup_root=/var/backups/package-rollback
snapshot_id="pre-rollback-${package}-$(date +%Y%m%d-%H%M%S)"
snapshot_dir="$backup_root/$snapshot_id"
if [[ -e "$snapshot_dir" ]]; then
    printf 'Error: snapshot destination already exists: %s\n' "$snapshot_dir" >&2
    exit 1
fi
install -d -o root -g root -m 0700 "$snapshot_dir"
{
    printf 'Package: %s\nPrevious version: %s\nRequested version: %s\n' \
        "$package" "$current_version" "$version"
    printf 'Created UTC: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    printf '\nAPT simulation:\n%s\n' "$simulation"
} >"$snapshot_dir/manifest.txt"
dpkg-query -W -f='${db:Status-Abbrev}\t${binary:Package}\t${Version}\n' "$package" \
    >"$snapshot_dir/package-state.tsv"
apt-mark showhold >"$snapshot_dir/holds.txt"
while IFS= read -r path; do
    if [[ "$path" == /etc/* && -f "$path" ]]; then
        printf '%s\n' "${path#/}" >>"$snapshot_dir/config-files.list"
    fi
done < <(dpkg-query -L "$package" 2>/dev/null)
touch "$snapshot_dir/config-files.list"
if [[ -s "$snapshot_dir/config-files.list" ]]; then
    tar -C / -czf "$snapshot_dir/package-configs.tar.gz" \
        --files-from="$snapshot_dir/config-files.list"
fi
chmod -R go-rwx "$snapshot_dir"
printf '\nCreating system snapshot (package state and package-owned configuration)...\n'
printf '  Snapshot ID: %s\n' "$snapshot_id"
printf '  Snapshot directory: %s\n' "$snapshot_dir"
printf '  Note: this is not a full filesystem or volume snapshot.\n'

printf '\nPerforming downgrade...\n'
printf '  Replacing %s (%s) with %s...\n' "$package" "$current_version" "$version"
DEBIAN_FRONTEND=noninteractive apt-get install -y --allow-downgrades --no-remove "$package=$version"
installed_version=$(dpkg-query -W -f='${Version}' "$package")
if [[ "$installed_version" != "$version" ]]; then
    printf 'Error: installed version %s does not match requested %s.\n' \
        "$installed_version" "$version" >&2
    exit 1
fi
printf '\nVerification:\n'
printf '  Installed version: %s\n  Downgrade: SUCCESSFUL\n' "$installed_version"
printf '\nTesting application...\n'
if [[ -n "${ROLLBACK_HEALTHCHECK_URL:-}" ]]; then
    command -v curl >/dev/null 2>&1 || {
        printf 'Error: curl is required for ROLLBACK_HEALTHCHECK_URL.\n' >&2
        exit 127
    }
    if curl --silent --show-error --fail --head --max-time 10 "$ROLLBACK_HEALTHCHECK_URL" >/dev/null; then
        case "$ROLLBACK_HEALTHCHECK_URL" in
            https://*) printf '  SSL verification: WORKING\n' ;;
            *) printf '  Application health check: HTTP request succeeded\n' ;;
        esac
    else
        printf 'Error: application health check failed at %s.\n' "$ROLLBACK_HEALTHCHECK_URL" >&2
        exit 1
    fi
else
    printf '  SSL verification: NOT RUN (set ROLLBACK_HEALTHCHECK_URL to the application HTTPS URL)\n'
fi
printf '\nRollback complete. Review package holds and security exposure before resuming automation.\n'
