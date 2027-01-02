# Implementation roadmap

The desktop behaviour-preservation checklist is maintained in [DESKTOP-PARITY.md](DESKTOP-PARITY.md). Do not mark a capability complete until its source logic has been reviewed, migrated, and covered by appropriate tests.

- [x] Establish a separate web solution and project boundaries.
- [x] Add IIS-hosted Windows Authentication expectation and authenticated API fallback policy.
- [x] Add central SQLite inventory read model and dashboard UI shell.
- [x] Add domain-group role policies (Viewer, Operator, Approver, Administrator).
- [x] Add read-only Active Directory discovery preview; no endpoint write or remote execution.
- [x] Add explicit AD-to-inventory import with a fresh AD re-query and objectGUID identity conflict protection.
- [x] Add durable audit event storage, bounded administrator-only query API, and dashboard activity view for discovery/import operations.
- [x] Add administrator-only bounded audit CSV export with formula-injection protection, matching filters and tests (CI verified).
- [x] Modularize inventory, discovery and audit API route registration into focused endpoint modules.
- [x] Audit authenticated authorization denials without weakening deny-by-default behavior.
- [x] Add deterministic role-inheritance unit tests, including unknown-role deny-by-default behavior.
- [x] Test server-configured role-to-domain-group mapping and deny-by-default empty configuration.
- [ ] Add end-to-end identity-to-role integration tests against Windows/IIS and real nested domain groups.
- [x] Add Windows token group integration tests for configured role membership and inherited Viewer access (CI verified).
- [x] Add AD discovery rule tests for stale records, disabled accounts, server/DC classification and malformed names.
- [x] Add inventory search and composable filters for hostname/IP, OS, subnet, patch status and identity status (application service, API validation and tests).
- [x] Capture AD operatingSystemVersion in inventory, persist/migrate it, filter by build and include it in CSV/UI (CI verified).
- [x] Add filtered Viewer-authorized inventory CSV export with formula-injection protection, audit and tests (CI verified).
- [x] Add inventory grouping by subnet, OS, patch status and identity state.
- [x] Add administrator-shared saved inventory views with persistent filters and audit events.
- [x] Add AD identity lifecycle history, hostname-reuse retirement/reset, schema backfill and administrator-only history API.
- [x] Port desktop update classification, install-order ranking, required-update gate, numeric KB ordering and KB5001716 standalone-deployment exclusion into tested UI-independent application rules.
- [x] Add Windows 10/11 and Server lifecycle assessment rules with edition-aware dates, explicit ESU uncertainty, LTSC review and tests (CI verified; source review 2026-12-30).
- [x] Add administrator-only manual Microsoft Product Lifecycle export sync and validated XLSX upload fallback, with atomic snapshot activation and last-known-good preservation (manual only; no scheduler).
- [x] Connect active Microsoft lifecycle snapshots to exact Windows 10/11 client product, edition and release inventory assessment; unmatched/ambiguous rows require review, ESU entitlement is not inferred, and server/LTSC rules remain separately guarded (CI verified).
- [x] Require every manual scan queue request to refresh the Microsoft lifecycle catalogue first. If online refresh fails, require a fresh administrator-uploaded official export from the last 24 hours; block queueing if neither succeeds. The queue API enforces this prerequisite and preserves the last-known-good snapshot. Actual endpoint scan execution remains disabled pending the remote worker and Windows acceptance gates.
- [x] Port desktop patch outcome/verification semantics and concurrent failure-brake threshold rules into tested UI-independent application services.
- [x] Port desktop endpoint preflight decision rules into pure, tested application services (server/DC/unknown role protection, missing/server/multi-session/virtual-desktop OS protection, pending reboot, battery, disabled services, active servicing and disk capacity).
- [x] Port desktop installer retry, exit-code, required-update failure-brake, Windows checkpoint, multi-file not-applicable aggregation and operator-safe failure diagnostics (CI verified).
- [x] Add fail-closed manual deployment approval and pilot gate rules, including independent approver identity and self-approval prevention (unit tests and Windows CI verified; rules remain unintegrated and do not enable deployment).

- [ ] Extract remaining reusable endpoint/domain logic from desktop application into UI-independent, testable services.
- [x] Add pure hardware UUID normalization and dummy OEM UUID rejection tests, keeping MachineGuid fallback labelled separately.
- [x] Add versioned SQLite persistence for administrator-approved hardware UUID baselines, with current AD inventory binding, duplicate protection and explicit retirement/re-enrollment (CI verified; no endpoint probe or enrollment API yet).
- [x] Add fixed read-only PowerShell identity probe payload, bounded JSON parser, stale/future timestamp rejection and assessment rules that keep AD GUID server-sourced and MachineGuid separate (CI verified; remote transport remains open).
- [x] Add fresh exact-name AD identity reader and fail-closed verification orchestration that compares current AD GUID to approved baseline before endpoint contact (unit tested; transport remains unimplemented).
- [x] Add explicit server-side identity enrollment and verification use cases, requiring current inventory binding, hardware UUID evidence, AD re-query after probing and refusal on identity changes (CI verified; real transport/API remain disabled).
- [x] Add pure remote-job ownership rules for supported task names, registration markers, generated job directories and cleanup gating (CI verified; no remote deletion/transport implementation yet).
- [x] Define agentless remote execution trust boundary, gMSA/IIS delegation model, EDR review and cleanup acceptance gate.
- [x] Add fail-closed endpoint identity assessment rules, separating hardware UUID proof from MachineGuid fallback.
- [ ] Implement independent endpoint identity verification; AD objectGUID association alone is not endpoint proof.
- [x] Define manual job type/state transition rules and cancellation semantics with tests.
- [x] Add persistent manual job records, legal state transitions, bounded per-target progress and transactional one-active-job-per-endpoint locks (CI verified).
- [x] Add safe manual online/offline scan queue API with current AD identity revalidation inside the same database transaction as job creation and endpoint locking, durable audit and no-execution boundary; validate request types and target selections (CI verified).
- [x] Add bounded requester-scoped job history API and operator/admin job monitor UI (CI verified).
- [x] Add requester-scoped job cancellation and stop-request API/UI, including access-rule tests and audit of denied cross-requester read/stop attempts (CI verified).

- [x] Add transactional successful scan-result persistence bound to the running job target, verified identity baseline and active lifecycle snapshot and successful sync run; atomically record scan history, inventory scan timestamp, job completion and audit (CI verified; remote worker remains open).
- [x] Surface latest successful scan facts in inventory reads, build/edition filters, lifecycle assessment and CSV; add a Viewer API for full update details and catalogue provenance while keeping AD-reported facts separate (CI pending; UI polish and remote worker remain open).
- [ ] Implement manual scan execution (online/offline), job ownership, progress, cancellation, endpoint safety checks and verified cleanup.
- [x] Add content-addressed central package storage, SHA-256 verification, safe filename rules, deduplication and metadata persistence with tests.
- [x] Add authenticated operator package upload and library APIs/UI with server-computed SHA-256 checks, bounded request size and explicit Pending signature state (CI verified).
- [x] Add on-demand stored package SHA-256/size recheck with tamper/missing-file tests and audit coverage (CI verified).
- [x] Reject package repository reparse-point roots, ancestors and content-path junction swaps; add Windows CI regression coverage for fail-closed integrity checks (CI verified).
- [x] Add bounded Administrator-only read-only package repository reconciliation for orphaned content, missing/tampered artifacts, staging-file age, scan errors and volume capacity diagnostics (Windows CI verified; staging age is not proof of inactivity).
- [ ] Add active-upload/verification leases and separately gated cleanup with fresh reference checks, conservative retention and exact-path ownership validation.
- [x] Add pure fail-closed exact-thumbprint publisher allowlist rules with extension scoping and edge-case tests (CI verified; does not replace Windows Authenticode verification).
- [x] Add Administrator-managed publisher allowlist and manual Windows signature-verification workflow with persisted OS-trust, byte-integrity and publisher-policy outcomes (CI verified; exact signer-to-artifact binding and full format-specific acceptance remain open).
- [ ] Complete authoritative signer-to-exact-artifact binding, full Microsoft/third-party format-specific trust acceptance and provenance evidence before deployment.
- [ ] Add manual deployment workflow with explicit target/update selection, health pre-checks, server protection, pilot gate, install ordering, failure brake, approval gates and outcome persistence.
- [x] Port and test explicit workstation-only restart permission, three-check offline confirmation, startup grace period and boot-time verification rules (CI verified).
- [ ] Add separate restart workflow, reboot detection, post-restart scan and verification reconciliation.
- [x] Refresh IIS deployment, security and audit runbooks to match implemented foundation controls.
- [x] Add a per-VLAN management network flow and EDR/XDR review matrix template; actual environment approval remains a production gate.
- [x] Document the shared-host four-admin browser access model, individual Windows identities, least-privilege role allocation and host setup checklist.

- [x] Add SQLite integrity/schema and package-storage write readiness endpoint with fail-closed dependency checks and automated tests (CI verified).
- [x] Validate backup/restore PowerShell syntax automatically in Windows CI (CI verified).
- [x] Add IIS-stopped backup script with SHA-256 manifest and path-separation safeguards (Windows CI syntax verified).
- [x] Add explicit restore script with manifest hash verification, pre-restore rollback copy and fail-closed IIS behavior after restore failure (Windows CI syntax verified).
- [x] Document backup/restore prerequisites, commands, recovery behavior and required restore-drill checks.
- [x] Add a controlled restore-drill evidence worksheet; actual target-server restore execution remains open.
- [ ] Complete a controlled restore drill on the target Windows Server/IIS build and validate filesystem ACLs, backup encryption, retention, off-host copies and recovery objectives.
- [ ] Complete production EDR/XDR review, database/package ACL review, desktop-parity reporting and multi-admin operational acceptance (initially validate with the first four administrators; do not impose a four-user ceiling).
- [ ] Consider automation only after every manual workflow and operational acceptance gate in DESKTOP-PARITY.md passes and the owner explicitly authorizes it.

No endpoint operation should be exposed until the corresponding authorization, audit, safety, cancellation, cleanup and integration tests exist. No automatic scheduling or unattended deployment is in scope before manual acceptance.
