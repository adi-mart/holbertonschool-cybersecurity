#!/bin/bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
require_root
require_command sshd

banner=/etc/issue.net
dropin_dir=/etc/ssh/sshd_config.d
dropin=$dropin_dir/99-hardening-banner.conf
if ! systemctl is-active --quiet ssh.service && ! systemctl is-active --quiet sshd.service; then
    printf 'Error: SSH service is not active; refusing to change its configuration.\n' >&2
    exit 1
fi
if ! confirm 'Install the SSH legal banner and reload the active SSH service?'; then
    printf 'Cancelled; no configuration was changed.\n'
    exit 0
fi
install -d -m 0755 "$dropin_dir"
banner_backup=''
dropin_backup=''
if [[ -e $banner ]]; then
    banner_backup="$banner.hardening.$(date +%Y%m%d%H%M%S).bak"
    cp -a "$banner" "$banner_backup"
fi
if [[ -e $dropin ]]; then
    dropin_backup="$dropin.hardening.$(date +%Y%m%d%H%M%S).bak"
    cp -a "$dropin" "$dropin_backup"
fi
cat > "$banner" <<'BANNER'
=====================================
AUTHORIZED ACCESS ONLY

This system is for authorized use only.
Unauthorized access is prohibited.
All activities may be monitored and logged.
=====================================
BANNER
chmod 0644 "$banner"
cat > "$dropin" <<'SSH_CONFIG'
Banner /etc/issue.net
SSH_CONFIG
chmod 0644 "$dropin"

if ! sshd -t; then
    printf 'Error: sshd rejected the new configuration; restoring saved files.\n' >&2
    if [[ -n $banner_backup ]]; then cp -a "$banner_backup" "$banner"; else rm -f "$banner"; fi
    if [[ -n $dropin_backup ]]; then cp -a "$dropin_backup" "$dropin"; else rm -f "$dropin"; fi
    exit 1
fi
ssh_unit=ssh.service
systemctl is-active --quiet "$ssh_unit" || ssh_unit=sshd.service
reload_ssh() {
    case "$1" in
        ssh.service) systemctl reload ssh.service ;;
        sshd.service) systemctl reload sshd.service ;;
        *) printf 'Error: unsupported SSH service unit: %s\n' "$1" >&2; return 1 ;;
    esac
}
if ! reload_ssh "$ssh_unit"; then
    printf 'Error: SSH reload failed; restoring prior banner configuration.\n' >&2
    if [[ -n $banner_backup ]]; then cp -a "$banner_backup" "$banner"; else rm -f "$banner"; fi
    if [[ -n $dropin_backup ]]; then cp -a "$dropin_backup" "$dropin"; else rm -f "$dropin"; fi
    reload_ssh "$ssh_unit" || printf 'Error: previous SSH configuration could not be reloaded; investigate immediately.\n' >&2
    exit 1
fi

effective=$(sshd -T | awk '$1 == "banner" { print $2; exit }')
[[ $effective == "$banner" ]] || { printf 'Error: effective SSH banner is %s, expected %s.\n' "$effective" "$banner" >&2; exit 1; }
printf '=== Legal Banner Configuration ===\n\nCreating banner in %s...\n\nBanner content:\n' "$banner"
cat "$banner"
printf '\nConfiguring SSH to display banner...\n  Banner %s: Enabled\n\nReloading SSH...\n\nVerification:\n' "$banner"
printf '  %s: EXISTS ✓\n  SSH Banner config: ENABLED ✓\n\nLegal banner configured.\n' "$banner"
