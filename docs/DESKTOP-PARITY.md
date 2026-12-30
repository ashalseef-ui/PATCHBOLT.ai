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
- [ ] Keep unknown devices and unknown OS/role protected; do not infer workstation safety from missing metadata.
- [ ] Maintain multi-VLAN/subnet inventory and endpoint reachability as separate facts.

### Scan and update catalogue
- [ ] Online scan through Windows Update Agent.
- [ ] Offline scan through wsusscn2.cab for endpoints without internet access.
- [ ] Warn when offline catalog is missing or older than 35 days; temporary scan service must be unregistered in a finally/cleanup path.
- [ ] Capture OS, build, subnet, IP, logged-on user, pending reboot and update policy/service indicators.
- [ ] Report restrictive Windows Update policy without modifying policy, service startup, GPO or endpoint configuration.
- [ ] Classify Driver, Servicing Stack, .NET, Defender/MSRT, Feature Upgrade, Security/Cumulative and Other updates consistently in UI, storage and reports.
- [ ] Preserve KB5001716 exclusion and Defender definition title-based comparison behaviour.
- [ ] Save a scan transaction atomically; a failed scan must not leave a partially replaced patch list.
- [ ] Preserve scan history/CSV output and recently-scanned information without treating stale results as current.

### Package repository and integrity
- [ ] Download packages centrally; endpoints do not independently download updates.
- [ ] Reuse verified packages across devices when title/package identity matches.
- [ ] Verify Microsoft update Authenticode status and publisher identity before use; verify copied package integrity.
- [ ] Verify MSI signatures and SHA-256 hashes; do not weaken publisher validation during migration.
- [ ] Skip missing/not-downloaded/non-installable packages with explicit Incomplete outcomes, not false success.
- [ ] Preserve retry/cancel behaviour for downloads and avoid corrupt/partial repository entries.
- [ ] Keep package provenance, source URL, hash, signature result and verification timestamp.

### Pre-deployment checks
- [ ] Confirm endpoint identity before any remote write or install.
- [ ] Check pending reboot and stop deployment until resolved.
- [ ] Check battery power and require AC power for deployment.
- [ ] Check required Windows Update services (wuauserv, BITS, cryptsvc) for disabled state; report only, do not silently enable them.
- [ ] Check active servicing/busy processes.
- [ ] Require free disk space of at least three times package size plus 2 GiB.
- [ ] Check Windows/endpoint readiness and report precise skip/failure reasons.
- [ ] Treat a pre-check skip as Incomplete, not an install failure and not a success.

### Install sequencing and outcomes
- [ ] Install in order: Servicing Stack, Windows Security/Cumulative, .NET, Other, Defender/MSRT.
- [ ] Within category, order by KB number.
- [ ] Treat Servicing Stack and Windows cumulative/security updates as required; stop further installs on that endpoint if a required update fails.
- [ ] Preserve Windows 11 24H2 / Server 2025 (build 26100+) multi-MSU DISM checkpoint handling.
- [ ] Retry transient installer-busy error 1618 up to two times with 60-second delay.
- [ ] Track planned, installed, failed, skipped, verified and still-missing outcomes per device/update.
- [ ] Preserve missing-after-success as a verification failure, not a successful install.
- [ ] Preserve Incomplete vs Failed vs Done result semantics.
- [ ] Apply a failure brake to stop starting additional endpoints after the configured failure threshold; already-running jobs may finish.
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
- [ ] Confirm restart by observing endpoint offline (three consecutive checks), then online, allow Windows startup time, and verify boot time changed when available.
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
- [ ] Support backup/restore, health monitoring, database migration and operational runbooks.
- [ ] Keep secrets, credentials, real domain group names, server addresses and tokens out of source control and logs.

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
