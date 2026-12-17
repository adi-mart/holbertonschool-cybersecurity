# NovaTech Patch Lifecycle and Remediation Report

**Status:** Exercise deliverable / provisional report
**Prepared:** 17 December 2026
**Audience:** NovaTech leadership, Security Operations, and service owners

## 1. Executive summary

This deliverable adds an APT/DPKG diagnostic and recovery toolkit, security-update and unattended-upgrades configuration scripts, rollback/hold utilities, and draft governance documents. The scripts are intended for authorized review and controlled execution on a compatible APT-based Linux host.

No target host was accessed and none of the operational scripts in this module was run. Therefore, this report records **work products**, not completed production remediation. The supplied assessment, [27-technical_findings.txt](../0x00_vulnerability_ecosystem/27-technical_findings.txt), explicitly records a provisional scenario assessment with **0 of 16 findings confirmed** and no target-side evidence. No claim that all vulnerabilities are remediated, that an update was installed, or that a service was restored can be substantiated from the available evidence.

## 2. Initial state and evidence

The exercise scenario describes stale APT/DPKG locks, interrupted package configuration, an invalid repository, an unavailable Apache service, vulnerable or unneeded vsftpd, security updates, SSH/MySQL/permission weaknesses, and a patch-automation requirement. These are scenario instructions and expected-output examples, not collected command output from NovaTech.

The technical assessment distinguishes 16 conditional leads from confirmed vulnerabilities. It notes that package-version strings do not establish vendor patch status, that service exposure and configuration were not tested, and that no exploitation evidence was collected. The companion [5x00 lesson](../5x00_vulnerability_ecosystem/README.md) provides the exercise context; it is not a substitute for host evidence.

## 3. Remediation actions and current status

The following actions are implemented as scripts. Their operational status remains **not run / not verified** until an authorized administrator executes them and stores the resulting evidence.

| Area / assessment lead | Deliverable | Evidence required to close |
|---|---|---|
| APT locks, interrupted packages, sources, database integrity | [0-diagnose_apt.sh](./0-diagnose_apt.sh), [1-unlock_dpkg.sh](./1-unlock_dpkg.sh), [2-repair_packages.sh](./2-repair_packages.sh), [3-fix_sources.sh](./3-fix_sources.sh) | Before/after diagnostics, APT source validation, `dpkg --audit`, and `apt-get check` output |
| Apache service recovery | [4-restore_apache.sh](./4-restore_apache.sh) | `apache2ctl configtest`, active service state, and an approved HTTP health check |
| F-01 possible vsftpd backdoor / F-13 anonymous FTP | [5-remove_vsftpd.sh](./5-remove_vsftpd.sh) | Package provenance, package removal, listener check, and confirmation that FTP is not required |
| Security package updates | [6-security_updates.sh](./6-security_updates.sh), [12-package_policy.sh](./12-package_policy.sh) | Vendor advisory/backport review, before/after package versions, and pending-update result |
| F-05 SSH authentication / F-16 X11 forwarding | [7-harden_ssh.sh](./7-harden_ssh.sh) | Key-based access tested before change; effective `sshd -T` settings and service validation |
| F-02 MySQL root authentication and binding | [8-harden_mysql.sh](./8-harden_mysql.sh) | DBA approval, protected credential handling, account/grant review, local login, and listener checks |
| F-06 cron permissions / F-10 SUID/SGID / F-12 credential exposure | [9-fix_permissions.sh](./9-fix_permissions.sh) | File metadata, ownership, web-server access-denial test, and secret rotation where exposure is confirmed |
| Consolidated exercise checks | [10-verify_remediation.sh](./10-verify_remediation.sh) | Per-check output and manual vendor-advisory review; it deliberately reports some CVE status as unconfirmed |
| Automatic update configuration and maintenance window | [13-setup_unattended.sh](./13-setup_unattended.sh), [14-security_only.sh](./14-security_only.sh), [15-blacklist_packages.sh](./15-blacklist_packages.sh), [16-maintenance_window.sh](./16-maintenance_window.sh) | Effective APT configuration, timer state/next run, approved origin list, and exception owners for blacklisted packages |
| Reboot, notification, and dry-run controls | [17-reboot_policy.sh](./17-reboot_policy.sh), [18-notification_setup.sh](./18-notification_setup.sh), [19-dry_run.sh](./19-dry_run.sh) | Effective reboot settings, working mail/syslog delivery, dry-run output, and approved maintenance window |
| Regression analysis, rollback, and package holds | [20-identify_bad_update.sh](./20-identify_bad_update.sh), [21-rollback_package.sh](./21-rollback_package.sh), [22-hold_package.sh](./22-hold_package.sh), [23-manage_holds.sh](./23-manage_holds.sh) | Correlated transaction logs, approved package version, application health check, hold owner/review date, and eventual release |
| Configuration export | [24-backup_config.sh](./24-backup_config.sh) | Restricted archive, SHA-256 checksum, restore test, and approved retention |

The following assessment leads remain outside the scope of a verified fix in this deliverable: F-03 (CVE-2019-0211) and F-08 (CVE-2018-15473) require package-specific vendor advisory/backport validation; F-09 (CVE-2021-2307) requires a supported fixed MySQL build and prerequisite review; F-11 (host firewall), F-14 (Apache directory listing), and F-15 (cron temporary-path handling) require separate host-specific assessment and remediation. F-04 and F-07 also require Apache package advisory and vulnerable-feature/path validation. The generic security-update script is not evidence that these CVEs are fixed.

## 4. Patch-management implementation

The implementation provides security-pocket package simulation/application, package-policy inspection, unattended-upgrades setup, security-origin filtering, package blacklisting, systemd maintenance-window overrides, scheduled reboot settings, syslog/local-mail configuration, a non-installing dry run, package transaction correlation, a guarded downgrade workflow, hold tracking, and a configuration archive with checksum.

The proposed schedule is package-list refresh at 02:00 (up to 30 minutes randomized delay), installation at 03:00 (up to 60 minutes delay), and automatic reboot at 04:00 only when the system reports that one is required and no users are logged in. The blacklist protects Apache, MySQL, Nginx, and Docker packages from unattended upgrades; this also blocks their automatic security fixes, so each needs an accountable manual review plan. Mail reporting depends on a working local mail transport.

The rollback utility creates a restricted package-state/configuration archive, **not** a complete system or volume snapshot. A package downgrade and a package hold can increase exposure; use them only under approved incident/change control and define a timely re-patching plan.

## 5. Configuration, verification, and recommendations

All shell scripts were checked with `bash -n` and made executable. They were not executed against a live package manager, SSH daemon, database, or web server. `shellcheck` was unavailable in the authoring environment. No APT configuration was applied to NovaTech and no backup archive was created.

Before production use:

1. Confirm OS release/support status, APT sources, package provenance, vendor advisories, and actual service requirements.
2. Review every script and configuration change with the host owner; test first on a representative non-production system.
3. Confirm SSH key access, MySQL recovery credentials, backup/restore capability, application health checks, local mail delivery, and monitoring before enabling automation or reboot.
4. Obtain policy approval; assign owners and expiry dates to every exception, hold, and blacklisted package.
5. Execute scripts in a controlled change window, preserve redacted command output and checksums, and update this report only with verified evidence.
6. Maintain a supported OS release, review pending security updates and holds at least monthly, and test restoration from configuration/package backups.

## 6. Appendices

Operational scripts delivered: `0-diagnose_apt.sh` through `10-verify_remediation.sh`, `12-package_policy.sh`, and `13-setup_unattended.sh` through `24-backup_config.sh`. The numbering intentionally follows the supplied task list; no task 11 was provided.

Governance documents delivered: [25-patch_note.md](./25-patch_note.md) (draft policy), [26-playbook.md](./26-playbook.md) (patch incident procedure), and this report. The initial evidence source is [27-technical_findings.txt](../0x00_vulnerability_ecosystem/27-technical_findings.txt); it remains unchanged and is not proof of target remediation.
