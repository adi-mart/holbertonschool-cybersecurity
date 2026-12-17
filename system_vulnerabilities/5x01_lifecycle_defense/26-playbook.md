# Patch-Related Incident Response Procedure

**Audience:** On-call Operations, Security, service owners, and database administrators
**Status:** Operational draft; align contacts and escalation routes with NovaTech's approved incident plan.

## 1. Detection criteria

Treat an update as a possible incident when a service degrades shortly after a package transaction, an unattended-upgrades run fails, APT/DPKG is left inconsistent, a required reboot does not complete, or monitoring reports a new TLS, authentication, availability, or data-integrity failure. Timing is a lead, not proof that an update caused the incident.

## 2. First five minutes

1. Acknowledge the alert, record UTC time, affected host/service, reporter, and customer impact; open an incident/change record.
2. Notify the on-call lead and service owner. Escalate immediately to Security for suspected compromise, data exposure, or an actively exploited vulnerability.
3. Check service health and recent deployment/patch times. Preserve the current remote session and ensure a tested recovery path before any reboot.
4. Do **not** kill an active `apt`, `dpkg`, or unattended-upgrades process, delete locks, start another package operation, or perform a broad downgrade.
5. Capture the initial status and logs to approved evidence storage. Redact secrets from report copies; do not alter original evidence.

## 3. Diagnosis

Record hostname, OS release, timezone/clock status, package versions, held packages, service state, and the exact symptom. Review:

- `/var/log/unattended-upgrades/unattended-upgrades.log`
- `/var/log/unattended-upgrades/unattended-upgrades-dpkg.log`
- `/var/log/dpkg.log` and rotated copies
- `/var/log/apt/history.log` and `/var/log/apt/term.log`
- system journal entries for APT, DPKG, and the affected service

Compare transaction timestamps with the first observed error. Use [20-identify_bad_update.sh](./20-identify_bad_update.sh) as a correlation aid, then confirm the candidate against service logs, package changelogs/vendor advisories, configuration changes, and a controlled health check. A nearby timestamp alone is not causal evidence.

## 4. Containment and rollback

1. Decide with the service owner and incident lead whether to fail over, disable a feature, or apply another reversible mitigation. Preserve availability and evidence.
2. Confirm the previous package version is available from a trusted source, inspect the proposed APT transaction, and make a recoverable backup. [21-rollback_package.sh](./21-rollback_package.sh) records package metadata and package-owned `/etc` files; it is **not** a full filesystem or volume snapshot.
3. Execute a downgrade only with change/incident approval, ensure APT will not remove other packages, and validate the exact installed version.
4. Run the application-specific health check and relevant security tests. Do not claim recovery until the service owner confirms.
5. If the package must be temporarily held, document the reason and owner with [22-hold_package.sh](./22-hold_package.sh). A hold blocks security updates too. Set a review deadline no later than 30 days, maintain compensating controls, and track a fixed version.
6. Release the hold after the fix is verified using [23-manage_holds.sh](./23-manage_holds.sh); schedule the supported update and close the exception.

If rollback fails, do not repeat speculative package operations. Escalate to the incident lead and platform owner; use the approved host recovery or rebuild procedure.

## 5. Communication

The incident lead coordinates updates to the service owner, Operations, Security, and business stakeholders. Communicate confirmed impact, affected services, actions taken, risks, and the next update time. Notify customers or regulators only through the organization's approved communications and legal/privacy process. Keep a timestamped decision and action log.

## 6. Post-incident review

Complete a blameless review after service stabilization. Record:

- Incident ID, dates/times, systems, owners, and customer impact.
- Detection source and timeline (alert, package transaction, symptom, containment, recovery).
- Confirmed root cause and evidence; distinguish facts from hypotheses.
- Package name, old/new versions, origin, transaction logs, and rollback result.
- What worked, what delayed recovery, and any security exposure during the hold.
- Corrective actions with an owner and due date (tests, monitoring, rollout, backups, policy/blacklist/hold review).
- Approval and date of hold release, patch reapplication, and final service-owner validation.
