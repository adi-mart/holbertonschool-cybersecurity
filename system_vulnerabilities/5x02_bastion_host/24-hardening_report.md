# Bastion Host Hardening Report

**Status:** Exercise deliverable; host changes and audit results are unverified  
**System:** Ubuntu/Linux bastion or web server (confirm distribution and release before use)  
**Prepared:** 18 December 2026

## 1. Executive Summary

This exercise provides scripts to measure a Lynis baseline, apply selected kernel and filesystem controls, review packages and privileged binaries, minimize selected services, lock the root password, and measure a final Lynis result. The scripts have been created but **have not been run against a server**. No security score, finding, successful remediation, or deployment readiness is asserted in this report.

Run the audits on the intended host, retain their output, review each proposed change for application and recovery requirements, and have an authorized administrator approve the final state before deployment.

## 2. Baseline Assessment

Baseline score, tests, warnings, and suggestions: **Not measured**.

Run `0-lynis_baseline.sh` on the target to save a timestamped baseline under `/var/log/hardening/`. Lynis findings are evidence for review, not proof by themselves that a control is exploitable or a system is compromised.

## 3. Hardening Measures Provided

### Kernel and network

- Disable IPv4/IPv6 packet forwarding.
- Disable acceptance and sending of ICMP redirects.
- Enable strict IPv4 reverse-path filtering.
- Enable TCP SYN cookies.
- Ignore broadcast echo requests and bogus ICMP errors while retaining unicast ping.
- Disable IPv4/IPv6 source-route acceptance.
- Verify running sysctl values and the persistent `/etc/sysctl.d/99-hardening.conf` file.

### Packages and executable tools

- Inventory selected compilers, debuggers, network tools, and Telnet.
- Preview compiler package removal before an administrator confirms it.
- Restrict discovered network tools to root ownership and mode `0750` after confirmation.
- Report selected GTFOBins candidates and their current permissions.

### Privileged binaries

- Inventory SUID/SGID files on the root filesystem and save the report.
- Remove SUID bits only from explicitly listed candidates after confirmation; preserve essential account-management binaries.
- Review every custom or unknown SUID/SGID file before making changes.

### Writable filesystems

- Configure `/tmp`, `/var/tmp`, and `/dev/shm` with `noexec,nosuid,nodev`.
- Back up `/etc/fstab` before changing entries and verify active mount options.
- Note that changing mount configuration can hide existing files or disrupt applications using temporary storage. Assess space, mount layout, containers, and boot dependencies first.

### Services and access

- Identify and optionally stop/disable CUPS, Avahi, and Bluetooth services. The script does not start SSH or web services; verify essential services yourself.
- Lock the root password only after sudoers and effective SSH root-login settings pass pre-flight checks.
- Configure and validate an SSH legal warning banner before reloading SSH.

## 4. Final Assessment

Final Lynis score and comparison: **Not measured**. Run `23-final_audit.sh` after recording the baseline. It compares current Lynis report data with the saved baseline and lists the report's current warnings and suggestions.

## 5. Remaining Recommendations

1. Review every audit finding with the system owner and map it to an approved change.
2. Verify backups, SSH recovery access, sudo access, service dependencies, and rollback steps before hardening.
3. Validate firewall policy, patch status, authentication policy, logging, monitoring, backups, and intrusion detection separately; these scripts do not comprehensively configure them.
4. Reboot only during an approved window, then rerun kernel, filesystem, service, access, and Lynis verification.
5. Record host identity, timestamp, operator, tool versions, saved audit outputs, exceptions, and approvals.

## 6. Sign-off Checklist

- [ ] Host, OS release, role, owner, and maintenance window recorded.
- [ ] Baseline Lynis report and findings reviewed.
- [ ] Change plan, impact, backups, and recovery access approved.
- [ ] Kernel controls verified both at runtime and in persistent configuration.
- [ ] Package removals, binary permissions, and SUID/SGID changes approved and verified.
- [ ] Temporary filesystem mounts verified after reboot.
- [ ] Essential services and application health verified.
- [ ] Sudo and SSH access verified from a separate session.
- [ ] Final Lynis report reviewed; remaining risks and exceptions accepted.
- [ ] CISO/system-owner sign-off recorded before deployment.

**Approver:** ____________________  
**Role:** ____________________  
**Date:** ____________________  
**Decision / exceptions:** ______________________________________________
