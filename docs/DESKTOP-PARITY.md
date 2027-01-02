# Desktop parity register and migration checklist

This register preserves the established PatchBolt desktop workflow as the reference behaviour for the web platform. It is a migration control document, not a claim that the web platform already implements these capabilities.

## Migration rules

- Preserve the desktop application's operational logic, safety checks, result semantics, operator decisions, checklists, reports and recovery paths unless a documented security review explicitly changes them.
- Extract reusable logic into UI-independent application/core services. Do not reference WinForms types from web services.
- Keep the desktop repository unchanged. Port by understanding and testing the existing implementation; do not couple the web solution to desktop UI code.
- Keep Scan, Download, Deploy, Restart and Verify as distinct, explicitly initiated workflow stages. Scanning must never trigger deployment.
- No persistent endpoint agent, no permanent endpoint service/task, and no GPO or Windows Update policy changes.
- Every remote action must have an explicit actor, target set, authorization decision, correlation/job ID, audit trail, cancellation semantics, bounded cleanup and a recorded outcome.
- Do not mark a device compliant merely because an installer reported success. Compliance requires a subsequent scan/verification result.
- Unknown device identity or OS type must fail closed for sensitive actions. Unknown OS/device role is treated as server-protected.
- No unattended scheduling or automation until the manual end-to-end workflows and operational acceptance checklist pass.

## Reference patch lifecycle

- [ ] Manual discovery/inventory selection.
- [ ] Manual scan (online Windows Update search or offline wsusscn2.cab scan).
- [ ] Review scan results, categories, severity, OS support/EOL, policy warnings and endpoint health.
- [ ] Manual package/catalog download to the central repository, with integrity verification.
- [ ] Review selected updates and install order; protect critical updates and allow explicit operator exclusions.
- [ ] Manual deployment, separate from scan, with per-target pre-checks and server approval.
- [ ] Optional pilot-first deployment ring; pilot results and required restart/verification gate before wider rollout.
- [ ] Restart only when explicitly selected and allowed; never auto-restart servers.
- [ ] Wait for confirmed offline/online transition and changed boot time when restart verification is requested.
- [ ] Re-scan after restart and compare requested updates against installed/missing state.
- [ ] Produce per-device and fleet reports, preserve incomplete/failed/skipped states and expose recovery actions.

## Logic and safety parity checklist

### Inventory and identity
- [ ] Preserve AD computer object GUID and distinguish it from independently verified endpoint identity.
- [ ] Preserve hardware UUID collection and reject known dummy OEM UUID values.
- [ ] Detect hostname reuse by a different machine; require explicit administrator retirement before re-import, preserve prior per-host repository/report history, and never mix identities.
- [ ] Search/filter/group inventory by hostname, OS/build/edition, role, subnet, status, last scan, EOL and identity state.
- [x] Web foundation: filter/group by hostname/IP, OS, subnet, patch status and identity status; administrator-shared saved views and filtered CSV export are implemented. Last-scan state (scanned/never scanned), scan recency (24 hours, 7 days, 30 days, older than 30 days), and AD-discovered endpoint role (workstation, member server, domain controller) are filterable and saved. Role is persisted with inventory and included in CSV export. Build, edition and lifecycle-status filters are implemented in inventory search, administrator-shared saved views and filtered CSV export. Lifecycle status remains an advisory assessment of AD-reported OS facts, not verified endpoint evidence.
- [ ] Keep unknown devices and unknown OS/role protected; do not infer workstation safety from missing metadata.
- [ ] Maintain multi-VLAN/subnet inventory and endpoint reachability as separate facts.

### Scan and update catalogue
- [x] Before accepting a manual scan queue request, refresh the central Microsoft Product Lifecycle catalogue. If online refresh fails, require a fresh administrator-uploaded official XLSX export from the last 24 hours; if neither path succeeds, block queueing rather than use stale lifecycle data. This is a manual prerequisite, not a scheduled job. Actual endpoint scan execution remains unimplemented.
- [ ] Online scan through Windows Update Agent.
- [ ] Offline scan through wsusscn2.cab for endpoints without internet access.
- [ ] Warn when offline catalog is missing or older than 35 days; temporary scan service must be unregistered in a finally/cleanup path.
- [x] Port and unit-test edition-aware Windows 10/11 and Server lifecycle assessment rules with explicit ESU uncertainty and LTSC review.
- [x] Connect the active Microsoft catalogue to exact Windows 10/11 client inventory assessment; missing/ambiguous mappings require review, and Server/LTSC remain on separately reviewed rules. Live endpoint OS fact collection and scan-result persistence/report integration remain open.
- [ ] Capture OS, build, subnet, IP, logged-on user, pending reboot and update policy/service indicators.
- [ ] Report restrictive Windows Update policy without modifying policy, service startup, GPO or endpoint configuration.
- [ ] Classify Driver, Servicing Stack, .NET, Defender/MSRT, Feature Upgrade, Security/Cumulative and Other updates consistently in UI, storage and reports.
- [x] Port and unit-test the UI-independent category classification rules. End-to-end scan UI, persistence and report propagation remain open.
- [x] Port and unit-test the KB5001716 standalone-deployment exclusion rule.
- [x] Port and test Defender definition title-based comparison: reused KB2267602 is matched by update title; other updates may match by KB. Scan execution/report wiring remains open.
- [ ] Save a scan transaction atomically; a failed scan must not leave a partially replaced patch list.
- [ ] Preserve scan history/CSV output and recently-scanned information without treating stale results as current.

### Package repository and integrity
- [ ] Download packages centrally; endpoints do not independently download updates.
- [ ] Reuse verified packages across devices when title/package identity matches.
- [ ] Verify Microsoft update Authenticode status and publisher identity before use; verify copied package integrity.
- [x] Implement central content-addressed package storage, server-computed SHA-256 validation and on-demand stored-file integrity rechecks with tamper/missing-file tests.
- [x] Implement Administrator-managed publisher allowlisting and manual Windows signature verification with persisted trust/policy outcomes; exact signer-to-artifact binding and complete format-specific acceptance remain open.
- [ ] Complete MSI/MSP/EXE/CAB/MSU format-specific signer validation, authoritative signer-to-artifact binding, provenance checks and target-Windows acceptance before deployment.
- [ ] Skip missing/not-downloaded/non-installable packages with explicit Incomplete outcomes, not false success.
- [ ] Preserve retry/cancel behaviour for downloads and avoid corrupt/partial repository entries.
- [ ] Keep package provenance, source URL, hash, signature result and verification timestamp.

### Pre-deployment checks
- [ ] Confirm endpoint identity before any remote write or install.
- [x] Port and unit-test the pure preflight decision for pending reboot and server-like OS protection (Windows Server, multi-session and virtual-desktop types); missing OS type fails closed. Remote fact collection and deployment enforcement remain open.
- [x] Port and unit-test the pure AC-power preflight decision; remote fact collection and deployment enforcement remain open.
- [x] Port and unit-test the pure disabled-required-service preflight decision. Remote service inspection remains open and must remain read-only.
- [x] Port and unit-test the pure active-servicing preflight decision. Remote process inspection remains open.
- [x] Port and unit-test the three-times-package-plus-2-GiB free-space rule. Remote disk fact collection remains open.
- [ ] Check Windows/endpoint readiness and report precise skip/failure reasons.
- [ ] Treat a pre-check skip as Incomplete, not an install failure and not a success.

### Install sequencing and outcomes
- [x] Port and unit-test category install-order ranking; actual installer execution remains open.
- [x] Port and unit-test numeric KB ordering within categories.
- [x] Port and unit-test required-update classification and the stop-following-updates decision; execution integration remains open.
- [x] Port and unit-test the build 26100+ multi-MSU checkpoint decision; DISM execution remains open.
- [x] Port and unit-test bounded 1618 retry count, 60-second delay and stop-aware retry decision; installer execution remains open.
- [x] Port and unit-test patch outcome vocabulary and missing-after-success verification semantics; per-device execution persistence remains open.
- [ ] Preserve missing-after-success as a verification failure, not a successful install.
- [x] Port and unit-test Incomplete, Failed and Done job aggregation semantics.
- [x] Port and unit-test the concurrent failure-brake threshold primitive; worker orchestration and already-running endpoint handling remain open.
- [ ] Unreachable/offline endpoints do not count as install failures for the failure brake.
- [ ] Cancellation must not claim an in-flight remote install has stopped when that cannot be confirmed.

### Pilot, servers and restart
- [ ] Pilot-first ring is explicit and requires restart/verification before wider rollout.
- [ ] Failure brake and pilot gate must be server-enforced, not UI-only.
- [ ] Require explicit per-job server confirmation (desktop reference uses the SERVERS confirmation).
- [ ] Re-check target ProductType/server role remotely; never rely solely on browser-supplied classification.
- [ ] Domain controllers/member servers and unknown roles are protected by default.
- [ ] Deployment never automatically restarts a server.
- [ ] Restart is a separate, auditable operator decision.
- [x] Port and unit-test explicit workstation-only restart permission, three consecutive offline checks, startup grace period, online return and boot-time-change verification rules. Remote restart workflow remains open.
- [ ] Do not retry access-denied or wrong-credential errors as transient startup errors.

### Remote footprint, EDR and cleanup
- [ ] Use a unique isolated temporary directory and unique one-shot task identity per job; no persistent agent.
- [ ] Restrict temporary directory ACLs to Administrators and SYSTEM; use a job lock to prevent concurrent collisions.
- [ ] Use structured result/progress/stop contracts and poll server-side job state.
- [ ] Operator Stop writes a stop signal checked between packages; report when the remote operation may still be running.
- [ ] Always attempt task and directory cleanup; verify cleanup and surface residual artifacts.
- [ ] Recover/clean stale job directories on next safe contact, with ownership and age checks.
- [ ] Avoid broad EDR exclusions. Document observable remote actions and obtain security-team review before allowlisting.
- [ ] Never silently change endpoint services, policy, GPO, firewall or security controls to make a job succeed.

### Reporting, audit and operations
- [ ] Preserve per-device scan CSV and deployment/verification reports.
- [ ] Preserve last outcome and X/Y verified summaries.
- [ ] Preserve human-readable operator errors plus full technical diagnostic logs.
- [ ] Audit actor, role, action, target, UTC timestamp, correlation ID, parameters summary, outcome and failure reason.
- [ ] Audit authentication/authorization denials and every state transition for scan/download/deploy/restart/verify/cancel/cleanup.
- [ ] Protect audit storage, define retention/export/backup and add append-only/central forwarding before compliance claims.
- [x] Add IIS-stopped backup/restore scripts, SHA-256 backup manifests, pre-restore rollback copy, fail-closed pool behavior after failed restore, and Windows CI PowerShell syntax validation. Target-host restore drill remains open.
- [ ] Keep secrets, credentials, real domain group names, server addresses and tokens out of source control and logs.

## Additional enterprise process and feature gap review

The desktop workflow checklist is necessary but not sufficient for a shared, multi-admin enterprise service. The following cross-cutting topics are explicit acceptance work and must not be assumed complete merely because the UI or API exists.

### Platform security and access lifecycle
- [ ] Define and test session lifetime, idle timeout, re-authentication for high-impact approvals, sign-out behaviour and concurrent-session handling under IIS Windows Authentication.
- [ ] Review CSRF protections for every state-changing browser endpoint; verify same-site cookie policy, origin checks where applicable and anti-forgery enforcement.
- [ ] Apply request validation, bounded payloads, upload quotas, safe error responses and abuse protection to every API, including expensive discovery/export operations.
- [ ] Define role separation and least-privilege group ownership, periodic access recertification, emergency access and administrator offboarding.
- [ ] Establish a secrets/certificate lifecycle: protected configuration, certificate renewal, service identity rotation and secret scanning in CI; never place secrets in repository or logs.
- [ ] Define security patching and supported-runtime lifecycle for the PatchBolt host itself, including .NET and Windows Server updates.

### Service reliability and data integrity
- [ ] Define database concurrency, backup consistency, migration rollback and schema-upgrade procedures for a live shared service; test interrupted upgrades and recovery.
- [ ] Define retention, archival and purge rules separately for inventory history, scan results, job output, package artifacts and audit records.
- [ ] Define health/readiness, structured logs, metrics, correlation IDs, alert thresholds and operator runbooks for application, database, storage and worker failures.
- [ ] Establish capacity tests for 500–2,000 endpoints, concurrent admins, large inventories, package uploads, audit growth and report exports; record measured limits.
- [ ] Define disk-space exhaustion behaviour, repository quotas, orphan/partial upload recovery and safe cleanup without deleting active or unowned artifacts.
- [ ] Define time synchronization requirements and UTC handling across IIS, database, endpoints and audit events; test clock skew and daylight-saving boundaries.
- [ ] Define high-availability expectations, single-host failure behaviour, restore time/data-loss objectives and whether a warm standby is required. Do not imply HA if the deployment is single-host.

### Enterprise change and support process
- [ ] Define change records, maintenance windows as operator-entered context (not automatic scheduling), deployment communication, approval evidence and rollback ownership.
- [ ] Define pilot cohort selection, success criteria, hold points, escalation path and explicit authorization to expand a rollout.
- [ ] Define incident response for suspected package compromise, identity mismatch, unauthorized admin activity, EDR alert, partial deployment and cleanup failure.
- [ ] Define support ownership, escalation contacts, operator training, version/release notes, upgrade/rollback procedure and known-issue communication.
- [ ] Establish software supply-chain controls for PatchBolt releases: dependency inventory/SBOM, vulnerability scanning, reproducible build provenance, signed release artifacts and protected release permissions.
- [ ] Define data classification and privacy boundaries for logged-on usernames, endpoint metadata, package contents and exported reports, including access and retention controls.

These items are deliberately unchecked. They require implementation, review or target-environment evidence; documenting them does not count as acceptance.

## Web implementation acceptance gates

1. **Foundation:** Windows authentication, role mapping, deny-by-default, central persistence, audit, inventory and authorization integration tests.
2. **Identity:** independent endpoint identity evidence and hostname-reuse protection. AD object GUID alone is not endpoint proof.
3. **Scan:** manual online/offline scan, job ownership, progress, cancellation, audit, cleanup and Windows integration tests.
4. **Repository:** safe package acquisition, provenance, signature/hash validation and repository integrity tests.
5. **Deploy:** explicit target/update selection, server approval, all pre-checks, sequencing, 1618 retry, failure brake, pilot gate, cancellation and remote cleanup tests.
6. **Restart/verify:** separate restart decision, reboot detection, post-restart rescan, outcome reconciliation and reporting.
7. **Operations:** IIS deployment, TLS, restricted service identity, NTFS/DB ACLs, backups, restore drill, logging, EDR review and multi-admin acceptance.
8. **Automation:** only considered after all manual gates above pass and the owner explicitly authorizes automation.

## Source reference

Primary desktop reference: `ashalseef-ui/PatchBolt`, especially `README.md`, `PatchBolt-v1.0.0/Core`, `Remote`, `Jobs`, `Scripts`, `UI`, `docs/REMOTE.md`, `docs/SECURITY.md` and `PatchBolt.Tests`.

This register is a preservation checklist. Each item must be traced to its source implementation, ported into UI-independent services where appropriate, and covered by tests before being marked complete.
