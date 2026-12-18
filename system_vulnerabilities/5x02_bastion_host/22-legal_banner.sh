#!/usr/bin/env bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
require_root
require_command sshd

banner=/etc/issue.net
dropin_dir=/etc/ssh/sshd_config.d
dropin=$dropin_dir/99-hardening-banner.conf
install -d -m 0755 "$dropin_dir"
if [[ -e $banner ]]; then cp -a "$banner" "$banner.hardening.$(date +%Y%m%d%H%M%S).bak"; fi
if [[ -e $dropin ]]; then cp -a "$dropin" "$dropin.hardening.$(date +%Y%m%d%H%M%S).bak"; fi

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
    [[ -e $banner.hardening.* ]] && cp -a "$(ls -t "$banner".hardening.* | head -n1)" "$banner" || :
    [[ -e $dropin.hardening.* ]] && cp -a "$(ls -t "$dropin".hardening.* | head -n1)" "$dropin" || rm -f "$dropin"
    exit 1
fi
if systemctl is-active --quiet ssh.service; then
    systemctl reload ssh.service
elif systemctl is-active --quiet sshd.service; then
    systemctl reload sshd.service
else
    printf 'Error: SSH service is not active; banner saved but service was not reloaded.\n' >&2
    exit 1
fi

effective=$(sshd -T | awk '$1 == "banner" { print $2; exit }')
[[ $effective == "$banner" ]] || { printf 'Error: effective SSH banner is %s, expected %s.\n' "$effective" "$banner" >&2; exit 1; }
printf '=== Legal Banner Configuration ===\n\nCreating banner in %s...\n\nBanner content:\n' "$banner"
cat "$banner"
printf '\nConfiguring SSH to display banner...\n  Banner %s: Enabled\n\nReloading SSH...\n\nVerification:\n' "$banner"
printf '  %s: EXISTS ✓\n  SSH Banner config: ENABLED ✓\n\nLegal banner configured.\n' "$banner"
