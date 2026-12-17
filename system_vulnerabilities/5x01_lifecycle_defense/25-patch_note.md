# NovaTech Patch Management Policy

**Status:** Draft for CISO and service-owner approval
**Policy owner:** Security Operations
**Review cycle:** At least annually and after a material incident

## 1. Purpose and scope

This policy defines how NovaTech inventories, evaluates, tests, deploys, verifies, and records operating-system and application-package updates on APT-managed Linux servers. It applies to production and non-production servers managed by NovaTech. Application releases, firmware, containers, and devices not managed by APT require their own patch process.

The policy does not assert that a package is vulnerable solely because its upstream version appears in a CVE range. Distribution package provenance, security advisories, backports, affected features, and reachability must be considered.

## 2. Roles and responsibilities

- **CISO / Security:** Owns this policy, approves exceptions and emergency risk decisions, and reviews overdue critical/high items.
- **Platform Operations:** Maintains APT sources, unattended-upgrades configuration, timers, logs, backups, and patch evidence.
- **Service owner:** Assesses application impact, provides a health check, approves service-specific maintenance, and confirms post-update operation.
- **Database administrator:** Reviews database packages, authentication changes, and database recovery plans.
- **On-call engineer:** Monitors scheduled updates, triages failures, preserves evidence, and follows the incident procedure in [26-playbook.md](./26-playbook.md).
- **Change approver:** Ensures routine and emergency changes have a recorded scope, owner, validation plan, and rollback plan.

## 3. Patch classification and target times

These are proposed maximum response times; the CISO must approve them against NovaTech's risk and service-level requirements.

| Class | Example criteria | Target |
|---|---|---:|
| Critical | Confirmed active exploitation, or severe exposure of a critical service | Mitigate immediately; patch or approved compensating control within 24 hours |
| High | Confirmed remotely reachable/high-impact issue or urgent vendor advisory | 7 calendar days |
| Medium | Confirmed issue with limited prerequisites or impact | 30 calendar days |
| Low | Hardening or low-impact issue | 90 calendar days |

Unverified scenario leads are investigated and prioritized, but must not be reported as confirmed vulnerabilities without supporting host evidence.

## 4. Update schedule

The proposed systemd maintenance window is:

- Package-list refresh: 02:00, with up to 30 minutes randomized delay.
- Security-package installation: 03:00, with up to 60 minutes randomized delay.
- Automatic reboot: 04:00 only when unattended-upgrades detects that a reboot is required; `Automatic-Reboot-WithUsers` is disabled.

Times use the server's local timezone. Operations must account for daylight-saving changes and verify the next timer run after changing overrides. Automatic reboot settings rely on the operating system's reboot-required signal; they do not prove that only kernel or libc updates can trigger that signal. Service owners must maintain monitoring and tested recovery procedures.

Only approved security origins are enabled for unattended upgrades. The exact origins must match the host's supported release and vendor subscriptions. Security-only configuration does not replace periodic review of non-security updates or operating-system lifecycle status.

## 5. Protected packages

The initial unattended-upgrades blacklist is:

- `apache2`, `apache2-bin`
- `mysql-server`, `mysql-server-*`
- `nginx`
- `docker-ce`

These packages require human review and a service-specific test plan before installation. Blacklisting also prevents their automatic security upgrades; the service owner and Security must therefore track their outstanding advisories and arrange a timely manual change. The list is a starting point, not a reason to defer patches indefinitely.

## 6. Exceptions, holds, and blacklist changes

An exception must record the package, exact affected host, reason, risk owner, compensating controls, approval, creation date, and expiry date. Package holds must have an owner and be reviewed within 30 days. Holds are temporary technical debt and must not silently become permanent. The package-hold registry is maintained by [22-hold_package.sh](./22-hold_package.sh) and [23-manage_holds.sh](./23-manage_holds.sh).

Blacklist changes require approval from Security and the service owner, a documented justification, an expiry/review date, and an alternative manual patch plan. Security-critical updates remain tracked while a package is held or blacklisted.

## 7. Emergency patching

For an actively exploited or otherwise urgent vulnerability, Security and Operations may authorize an out-of-band change. Confirm the affected vendor package and exposure, identify a supported fixed build, take a recoverable configuration/package-state backup, simulate the transaction, notify the service owner, apply the smallest necessary change, and run application and security checks. If patching must be delayed, apply a documented compensating control and set a dated exception. Follow the incident process if service impact occurs.

## 8. Compliance and auditing

Operations must retain APT/unattended-upgrades logs, package transaction records, approvals, exception/hold records, backup checksums, simulation results, and post-change health-check results under the approved retention policy. The proposed log paths are `/var/log/unattended-upgrades/`; syslog and local email are enabled only when the host has a functioning logging and mail transport.

Before enabling a change, run the dry-run procedure in [19-dry_run.sh](./19-dry_run.sh). After changes, record installed package versions, pending security updates, timer state, reboot state, and service health. Security reviews overdue patches and holds at least monthly. This policy becomes effective only after formal approval and implementation validation.
