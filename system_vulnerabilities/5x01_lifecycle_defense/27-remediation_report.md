# NovaTech Patch Lifecycle and Remediation Report

**Status:** Provisional exercise report; production remediation not verified
**Prepared:** 17 December 2026
**Audience:** NovaTech leadership, Security Operations, and service owners

## 1. Executive Summary

This engagement deliverable provides a set of APT/DPKG recovery and patch-management scripts, together with a draft policy and an incident-response playbook. It is designed for review and controlled use on a supported, APT-managed Linux host.

**Board-level status:** No NovaTech host was accessed, no operational script was run, and no production configuration was changed. The assessment report records **0 of 16 findings confirmed** because no host evidence was supplied. Accordingly, this document does not claim that a vulnerability has been remediated, that packages have been upgraded or rolled back, or that Apache/MySQL/SSH has been changed.

The exercise scenario describes package-manager damage attributed to Kevin, possible vulnerable services, insecure configurations, and a need for automatic security patching. Scripts now provide procedures to investigate and address these scenarios. The highest operational risks before deployment are accidental SSH lockout, database credential/configuration changes, unattended reboot, and critical packages being excluded from automatic security fixes by the blacklist.

**Leadership decisions requested:** approve the patch policy and response times; assign service owners for blacklisted packages and package holds; approve an application-specific health check and maintenance window; and authorize a non-production pilot before production rollout. Security Operations should update this report only after collecting and reviewing host evidence.

## 2. Initial State

### Kevin's exercise scenario

The task narrative describes the following **scenario state**, not observed NovaTech command output:

- DPKG/APT locks may be stale and an earlier package operation may have been interrupted.
- Three PHP packages are described as half-configured: `libapache2-mod-php7.2`, `php7.2-common`, and `php7.2-mysql`.
- `/etc/apt/sources.list.d/broken.list` is described as invalid or unreachable.
- Apache is described as unavailable; vsftpd 2.3.4 is presented as an unwanted service.
- The exercise expects SSH, MySQL, SUID/world-writable files, and web-root credential examples to require hardening.
- Security updates, automatic update timing, reboot policy, logging, rollback, and hold management are requested.

No package database, lock owner, APT source response, daemon configuration, listening port, file metadata, or update log from the target was provided. The scenario therefore cannot establish that these conditions existed on a real host or that Kevin caused them.

### Assessment evidence

The source assessment, [27-technical_findings.txt](../0x00_vulnerability_ecosystem/27-technical_findings.txt), is explicitly provisional: it lists 16 conditional leads and records **0 confirmed on target**. It warns that upstream version strings alone do not prove a vendor package is vulnerable, and that service exposure, configuration, prerequisites, and reachability were not tested. See also the [5x00 exercise README](../5x00_vulnerability_ecosystem/README.md). Neither document is a substitute for host-side evidence.

## 3. Remediation Actions

The table records the response implemented in the exercise scripts and the evidence still required. **Script created** does not mean **host remediated**.

| Finding / area | Response prepared | Status and closure evidence |
|---|---|---|
| Exercise package-manager damage | [0-diagnose_apt.sh](./0-diagnose_apt.sh) diagnoses locks, package states, sources, and consistency; [1-unlock_dpkg.sh](./1-unlock_dpkg.sh), [2-repair_packages.sh](./2-repair_packages.sh), and [3-fix_sources.sh](./3-fix_sources.sh) provide guarded recovery steps. | Not run. Capture before/after output, confirm no package process owns a lock, validate every source, and verify `dpkg --audit` plus `apt-get check`. |
| Apache service unavailable | [4-restore_apache.sh](./4-restore_apache.sh) tests `apache2ctl -t`, starts Apache, checks active state, and requests `http://localhost/`. | Not run. Save configuration-test, service, and approved application-health-check results. |
| F-01 possible vsftpd backdoor | [5-remove_vsftpd.sh](./5-remove_vsftpd.sh) stops and purges vsftpd, then checks package state and port 21. | Not run. Verify package provenance and that FTP is not required; confirm no listener remains. Package removal alone does not prove a backdoor was present or eradicate an earlier compromise. |
| F-02 MySQL root authentication | [8-harden_mysql.sh](./8-harden_mysql.sh) sets a generated root password, removes anonymous/test accounts, restricts bind address, and restarts MySQL. | Not run. DBA must validate authentication plugins, grants, recovery access, and local/remote connectivity. Approved socket authentication may be preferable to forcing a password. |
| F-03 Apache CVE-2019-0211 | Security updates are available through [6-security_updates.sh](./6-security_updates.sh). | **Unverified.** Confirm the installed vendor build, MPM/prerequisites, security advisory/backport, and any relevant worker compromise evidence. |
| F-04 Apache CVE-2021-44790 | Security updates are available through [6-security_updates.sh](./6-security_updates.sh); [10-verify_remediation.sh](./10-verify_remediation.sh) checks relevant vendor changelog entries. | **Unverified.** Confirm package fix/backport and whether `mod_lua` and the affected request path are present/reachable. |
| F-05 SSH root/password authentication | [7-harden_ssh.sh](./7-harden_ssh.sh) backs up the config, applies SSH hardening, tests effective settings, then reloads SSH. | Not run. Verify key-based access and an alternate recovery session before disabling password login; retain `sshd -T` and service-check output. |
| F-06 world-writable cron script | [9-fix_permissions.sh](./9-fix_permissions.sh) sets the named exercise scripts to restrictive modes. | Not run. Verify actual owner/mode, all parent directories, and the cron execution identity. |
| F-07 Apache CVE-2021-39275 | Security updates are available through [6-security_updates.sh](./6-security_updates.sh); [10-verify_remediation.sh](./10-verify_remediation.sh) checks relevant vendor changelog entries. | **Unverified.** Confirm vendor fix/backport and whether an external module passes untrusted input to the affected function. |
| F-08 OpenSSH CVE-2018-15473 | SSH configuration hardening is provided by [7-harden_ssh.sh](./7-harden_ssh.sh). | **Unverified.** Hardening is not a package fix; check the OpenSSH vendor advisory/backport and installed package version. |
| F-09 MySQL CVE-2021-2307 | Database hardening is provided by [8-harden_mysql.sh](./8-harden_mysql.sh). | **Unverified.** Authentication/bind changes do not patch this CVE. Confirm vendor package status, prerequisites, and an approved supported upgrade. |
| F-10 non-standard SUID/SGID | [9-fix_permissions.sh](./9-fix_permissions.sh) removes privilege bits from the named exercise binary if present. | Not run. Inventory all non-standard SUID/SGID files, establish ownership/business purpose, and verify the actual changed mode. |
| F-11 host firewall | No firewall change is included in this exercise scope. | **Open.** Collect current policy and approved network flows, then implement and test a change through the network-control process. |
| F-12 credential-like values in configuration | [9-fix_permissions.sh](./9-fix_permissions.sh) handles the named web-root examples and denies Apache access to a linked `.env`. | Not run. Find actual secret locations, verify web access denial, and rotate confirmed exposed credentials. The example paths do not prove that secrets exist there. |
| F-13 anonymous FTP | Purging vsftpd is covered by [5-remove_vsftpd.sh](./5-remove_vsftpd.sh). | Not run. Confirm FTP is unneeded and verify no alternate FTP daemon/configuration remains. |
| F-14 Apache directory listing | No directory-listing change is included. | **Open.** Review effective Apache configuration and the uploads path; disable indexing only where not required and test the application. |
| F-15 cron temporary-path handling | No cron temporary-file remediation is included. | **Open.** Inventory actual jobs and scripts, inspect temporary-file handling, and fix only evidenced unsafe behavior. |
| F-16 SSH X11 forwarding | [7-harden_ssh.sh](./7-harden_ssh.sh) sets `X11Forwarding no`. | Not run. Verify effective configuration and confirm no required X11 use. |

The consolidated [10-verify_remediation.sh](./10-verify_remediation.sh) checks selected exercise targets; it is not a full verification of all 16 assessment leads. Its output must be retained and supplemented with vendor advisories and host evidence.

## 4. Patch Management Implementation

The delivered scripts provide:

- APT package policy inspection and security-pocket simulation/application using [6-security_updates.sh](./6-security_updates.sh) and [12-package_policy.sh](./12-package_policy.sh).
- Unattended-upgrades setup, security-origin filtering, and a package blacklist through [13-setup_unattended.sh](./13-setup_unattended.sh), [14-security_only.sh](./14-security_only.sh), and [15-blacklist_packages.sh](./15-blacklist_packages.sh).
- Timer scheduling, automatic reboot, syslog/email settings, and a non-installing validation run through [16-maintenance_window.sh](./16-maintenance_window.sh), [17-reboot_policy.sh](./17-reboot_policy.sh), [18-notification_setup.sh](./18-notification_setup.sh), and [19-dry_run.sh](./19-dry_run.sh).
- Update-log correlation, version rollback, time-limited holds, hold release, and configuration export through [20-identify_bad_update.sh](./20-identify_bad_update.sh), [21-rollback_package.sh](./21-rollback_package.sh), [22-hold_package.sh](./22-hold_package.sh), [23-manage_holds.sh](./23-manage_holds.sh), and [24-backup_config.sh](./24-backup_config.sh).

The proposed timing is package-list refresh at 02:00 with up to 30 minutes of random delay, security package installation at 03:00 with up to 60 minutes of random delay, and reboot at 04:00 only when the operating system reports a reboot is required and no users are logged in. Times are local to the host. The reboot signal is not limited by this configuration to kernel/libc updates alone.

The initial blacklist covers Apache, MySQL, Nginx, and Docker packages. Blacklisting prevents unattended security fixes as well as other automatic updates; each protected package therefore needs a named owner, manual patch plan, and review date. A package hold has the same security-update consequence. Email reports require a functioning local mail transport, and dry-run output must be checked before activation.

## 5. Configuration Details

| Configuration location | Intended settings |
|---|---|
| `/etc/apt/apt.conf.d/20auto-upgrades` | Update package lists and run unattended upgrades daily; download upgradeable packages; autoclean interval 7 days. |
| `/etc/apt/apt.conf.d/50unattended-upgrades` | Allowed origins limited to configured security pockets; automatic reboot enabled at 04:00, with reboot suppressed when users are logged in; mail recipient `root`, report on change, mail not restricted to errors, syslog enabled with `daemon` facility, log directory `/var/log/unattended-upgrades`. |
| `/etc/apt/apt.conf.d/99local-package-blacklist` | Regex blacklist for Apache, MySQL server, Nginx, and Docker CE package names. |
| `/etc/systemd/system/apt-daily.timer.d/99-maintenance-window.conf` | `OnCalendar=*-*-* 02:00`; randomized delay 30 minutes. |
| `/etc/systemd/system/apt-daily-upgrade.timer.d/99-maintenance-window.conf` | `OnCalendar=*-*-* 03:00`; randomized delay 60 minutes. |
| `/var/log/unattended-upgrades/` | Unattended-upgrades and DPKG transaction logs; delivery/retention must be confirmed on each host. |
| `/var/log/package_holds.log` | UTC timestamp, package, installed version, and reason for each recorded hold. |
| `/var/backups/patch-config-*.tar.gz` | Root-restricted export of selected APT sources/configuration, timer overrides, and hold registry with SHA-256 checksum. |

The rollback helper stores package-state metadata and package-owned `/etc` files under `/var/backups/package-rollback/`. This is **not** a full filesystem/volume snapshot and does not replace tested host backups.

## 6. Recommendations

1. Approve this report's proposed policy and response targets before production deployment.
2. Verify supported OS release, package provenance, APT source trust, security-pocket availability, and vendor backports.
3. Pilot all scripts on a representative non-production host; capture exit status and before/after evidence.
4. Test SSH key access, MySQL recovery, Apache health checks, mail delivery, timer schedules, reboot behavior, and backup restoration before enabling automation.
5. Assign owners and review dates to every blacklisted package and hold; review holds at least every 30 days and promptly reapply the approved security fix.
6. Complete host-specific work for F-11, F-14, and F-15, and close CVE leads only with package-advisory and affected-feature evidence.
7. Preserve logs and checksums according to NovaTech's retention and access-control policy. Redact report copies without altering originals.
8. Update the remediation status only after authorized execution and independent verification; do not report the exercise's expected output as observed fact.

## 7. Appendices

### A. Deliverables

Operational scripts: `0-diagnose_apt.sh` through `10-verify_remediation.sh`, `12-package_policy.sh`, and `13-setup_unattended.sh` through `24-backup_config.sh`. The numbering follows the supplied task list; no task 11 was supplied.

Governance documents: [25-patch_note.md](./25-patch_note.md) (draft policy), [26-playbook.md](./26-playbook.md) (incident-response procedure), and this report.

### B. Validation performed

All shell scripts in the module passed `bash -n` and use `#!/bin/bash`; they were not run against a live package manager, SSH daemon, database, or web server. `shellcheck` was unavailable in the authoring environment. No APT configuration was applied to NovaTech and no backup archive was created.

### C. Source assessment

The source technical findings document is [27-technical_findings.txt](../0x00_vulnerability_ecosystem/27-technical_findings.txt). It remains unchanged and is a provisional scenario assessment, not proof of target remediation.
