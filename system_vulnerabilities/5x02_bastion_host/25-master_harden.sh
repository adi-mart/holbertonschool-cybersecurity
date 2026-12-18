#!/bin/bash
set -euo pipefail
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
source "$SCRIPT_DIR/lib-hardening.sh"
require_root

for command_name in lynis sudo sshd visudo systemctl apt-get findmnt; do
    require_command "$command_name"
done
admin_user=${SUDO_USER:-}
[[ -n $admin_user && $admin_user != root ]] || {
    printf 'Error: run this master workflow via sudo from a non-root administrator account.\n' >&2
    exit 1
}
sudo -l -U "$admin_user" >/dev/null 2>&1 || {
    printf 'Error: sudo access for %s could not be verified; refusing partial hardening.\n' "$admin_user" >&2
    exit 1
}
visudo -c >/dev/null || {
    printf 'Error: sudoers configuration is invalid; refusing partial hardening.\n' >&2
    exit 1
}
[[ $(sshd -T 2>/dev/null | awk '$1 == "permitrootlogin" { print $2; exit }') == no ]] || {
    printf 'Error: effective SSH PermitRootLogin is not "no"; refusing partial hardening.\n' >&2
    exit 1
}
if ! systemctl is-active --quiet ssh.service && ! systemctl is-active --quiet sshd.service; then
    printf 'Error: SSH service must be active before this workflow can proceed.\n' >&2
    exit 1
fi

output_dir=${HARDENING_LOG_DIR:-/var/log/hardening}
install -d -m 0750 "$output_dir"
log_file="$output_dir/master-$(date +%Y%m%d-%H%M%S).log"
exec > >(tee -a "$log_file") 2>&1

printf '=== Bastion Host Master Hardening ===\n'
printf 'Log: %s\n' "$log_file"
printf 'This workflow changes kernel settings, packages, mount configuration, services, file modes, and account access.\n'
printf 'Review the scripts and confirm recovery access and backups before proceeding.\n'
if ! confirm 'Apply the complete hardening workflow to this host?'; then
    printf 'Cancelled; no hardening actions were started.\n'
    exit 0
fi

export HARDENING_ASSUME_YES=1
run_step() {
    local script=$1
    printf '\n[%s] %s\n' "$(date --iso-8601=seconds)" "$script"
    bash "$SCRIPT_DIR/$script"
}

verify_kernel_controls() {
    local control key expected actual
    local -a controls=(
        'net.ipv4.ip_forward=0'
        'net.ipv6.conf.all.forwarding=0'
        'net.ipv4.conf.all.accept_redirects=0'
        'net.ipv4.tcp_syncookies=1'
    )
    for control in "${controls[@]}"; do
        key=${control%%=*}
        expected=${control#*=}
        actual=$(sysctl -n "$key")
        [[ $actual == "$expected" ]] || {
            printf 'Error: kernel control %s is %s; expected %s.\n' "$key" "$actual" "$expected" >&2
            return 1
        }
    done
}

verify_compiler_removal() {
    local compiler
    for compiler in gcc g++ make; do
        if command -v "$compiler" >/dev/null 2>&1; then
            printf 'Error: compiler/build tool remains available: %s (%s).\n' \
                "$compiler" "$(command -v "$compiler")" >&2
            return 1
        fi
    done
    printf 'Compiler verification: gcc, g++, and make are absent.\n'
}

verify_tmp_hardening() {
    local mountpoint
    for mountpoint in /tmp /var/tmp /dev/shm; do
        mount_has_options "$mountpoint" noexec nosuid nodev || {
            printf 'Error: %s is missing required noexec,nosuid,nodev mount options.\n' \
                "$mountpoint" >&2
            return 1
        }
    done
    printf 'Filesystem verification: noexec,nosuid,nodev active on /tmp, /var/tmp, and /dev/shm.\n'
}

verify_service_minimization() {
    local service enabled
    for service in cups.service avahi-daemon.service bluetooth.service; do
        if systemctl is-active --quiet "$service"; then
            printf 'Error: unnecessary service remains active: %s.\n' "$service" >&2
            return 1
        fi
        enabled=$(systemctl is-enabled "$service" 2>/dev/null || true)
        if [[ $enabled == enabled || $enabled == enabled-runtime ]]; then
            printf 'Error: unnecessary service remains enabled: %s.\n' "$service" >&2
            return 1
        fi
    done
    printf 'Service verification: cups, avahi-daemon, and bluetooth are inactive and disabled.\n'
}

run_step 0-lynis_baseline.sh
run_step 9-package_audit.sh
run_step 12-lolbins_audit.sh
run_step 13-suid_audit.sh
for script in \
    2-disable_forwarding.sh \
    3-block_redirects.sh \
    4-rp_filter.sh \
    5-syn_cookies.sh \
    6-icmp_config.sh \
    7-source_routing.sh \
    10-remove_compilers.sh \
    11-restrict_nettools.sh \
    15-remove_suid.sh \
    17-harden_tmp.sh \
    18-harden_other_tmp.sh \
    20-minimize_services.sh \
    21-lock_root.sh \
    22-legal_banner.sh \
    8-verify_kernel.sh \
    19-verify_filesystem.sh \
    13-suid_audit.sh \
    23-final_audit.sh; do
    run_step "$script"
    [[ $script != 10-remove_compilers.sh ]] || verify_compiler_removal
    [[ $script != 8-verify_kernel.sh ]] || verify_kernel_controls
    [[ $script != 19-verify_filesystem.sh ]] || verify_tmp_hardening
    [[ $script != 20-minimize_services.sh ]] || verify_service_minimization
done

printf '\nMaster hardening workflow completed.\n'
printf 'Review the log and final audit before approving production use: %s\n' "$log_file"
