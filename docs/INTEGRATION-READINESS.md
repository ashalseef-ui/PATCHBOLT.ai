# PATCHBOLT.ai — PB-ARCH-001 Integration Readiness

**Role:** Chief Engineer and Integration Lead  
**Repository:** `ashalseef-ui/PATCHBOLT.ai`  
**Audit date:** 2027-01-02  
**Baseline:** `main` at `2b853ef329e9782ec6e6fc7612148d41fc828484`  
**Working branch:** `integration/pb-arch-001-release-candidate`

## Executive decision

**Release candidate: NOT READY. Integration acceptance: BLOCKED.**

The four workstreams are not yet complete and independently accepted. PB-ASG-001 now has an active draft implementation in PR #18, but its production verifier deliberately leaves exact signer binding false. CI run #1031 has passed on the current head; critical signer-association, evidence-authenticity, request-creation race and shared migration blockers remain. PB-ASG-002 and PB-ASG-003 have successful CI evidence on their current heads but still require independent review and trust/operational prerequisites. PB-ASG-004 CI is green, but a controlled Windows restore drill and independent review remain. No changes have been made to `main`; no PR has been merged and no deployment has been attempted.

This branch contains this integration register only. It does not silently combine or accept the workstream branches.

## 1. Baseline architecture and integration boundaries

The existing solution is a .NET 10 solution with these project boundaries:

- `PatchBolt.Core`: domain types and invariants.
- `PatchBolt.Application`: use cases, policy and interfaces.
- `PatchBolt.Infrastructure`: SQLite, Active Directory and external adapters.
- `PatchBolt.Web`: ASP.NET Core/IIS host, authorization, endpoints and browser assets.
- Tests are split between Application and Web projects; the repository CI also runs JavaScript syntax, PowerShell syntax and PowerShell path-safety/integrity checks.

The current host uses Windows Authentication, role-based authorization, a central antiforgery middleware for state-changing API calls, and centralized security response headers. `Program.cs` is the composition root and is therefore a cross-workstream integration hotspot.

SQLite migrations are initialized through `SqliteSchemaInitializer`. PB-ASG-001 and PB-ASG-002 both independently add different evidence tables under `if (currentVersion < 24)` and both set the schema version to 24. This is a confirmed migration collision: if one module's migration 24 is already applied, the other module's `currentVersion < 24` block is skipped, leaving its table and triggers absent. If both blocks execute in one v23 initialization, both see the initially-read version 23 and attempt to insert version 24, causing a duplicate-version failure and transaction rollback. A simple reassignment to version 25 is not sufficient for both merge orders. The migration plan must be coordinated so each named schema change is applied exactly once regardless of PR order (for example, a shared combined migration or independently tracked idempotent migrations), with tests for both integration orders and upgrades from populated v23 databases. PB-ASG-003 reuses the existing manual-job tables and repository; its reviewed diff does not add a migration. PB-REL-001 is PowerShell backup/restore work and does not alter the application schema.

## 2. Workstream register

| Workstream | Branch / PR | Current observed head | CI evidence | Integration status |
|---|---|---|---|---|
| PB-ASG-001 signer-to-artifact binding | `security/authoritative-package-signer-binding`; draft PR #18 | `a92a18920e3bbfba77ac6c65ceb435f9760ffc46` | Run [53306188709](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/53306188709) in progress on current head; build passed, .NET tests running | **PARTIAL — fail-closed draft; signer association and evidence integrity incomplete** |
| PB-ASG-002 applicability evidence | `security/authoritative-os-build-applicability`; PR #13 | `a43f1d6b1da0cbac95c4df9fb063eb8da14e3311` | Run [53305279150](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/53305279150) succeeded | **Review and trust configuration required** |
| PB-ASG-003 job management | `feature/manual-job-management-console-clean`; draft PR #14 | `c7521fb387d88b5a5822348a8b1feab676830700` | Run [53305672928](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/53305672928) succeeded (509 Application + 68 Web tests) | **Review findings remain open** |
| PB-REL-001 backup/recovery | `reliability/enterprise-backup-restore-integrity`; draft PR #19 | `659a6b6808804c29fe71206177efb62e4f04ca77` | Run [53305949575](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/53305949575) succeeded on latest head | **CI green; operational restore drill and independent review remain** |

Earlier branch comparisons against the baseline were 44/0, 74/0, 18/0 and 17/0 respectively; these counts are historical snapshots and are not asserted as current after continued branch updates. These are isolated branches; the integration register does not combine their code.

## 3. Cross-workstream compatibility review

### 3.1 Shared integration points

- **Composition root:** PB-ASG-002 changes `src/PatchBolt.Web/Program.cs` to register the applicability provider, trust configuration, integrity store and assessment service. PB-ASG-003 does not change this file in its current diff. Any signer-binding implementation will also need composition-root registration and must be coordinated here.
- **Deployment preflight:** PB-ASG-002 extends the existing `SqliteDeploymentRequestRepository` and the current applicability evaluator. PB-ASG-001 must extend the same deployment trust path rather than create a parallel approval policy. Both controls must be revalidated at request creation and approval.
- **SQLite schema — integration blocker:** PB-ASG-001 adds `package_signer_evidence` as migration 24; PB-ASG-002 adds `package_applicability_evidence` as migration 24. Both branches are based on the same main baseline and use the same `currentVersion < 24` gate and insert version 24. If one branch's migration is already applied, the other branch skips its schema block because the database is already at version 24. If both blocks run from v23 in one initializer invocation, both conditions see the initially-read version 23 and both try to insert version 24, causing a duplicate-version failure and transaction rollback. Do not resolve this by merely changing one number to 25: that is unsafe for the opposite application order. Coordinate a shared migration plan with independently tracked/idempotent migration application or a combined migration, and test both workstream orders plus populated v23 upgrades. No migration is present in the PB-ASG-003 diff.
- **Browser asset:** PB-ASG-002 changes the deployment update identifier input in `wwwroot/index.html`; PB-ASG-003 adds the administrator jobs navigation and console markup to the same file. These are separate functional regions but still require a combined-file merge and browser regression check.
- **CI workflow:** PB-ASG-004 changes `.github/workflows/ci.yml` to run PowerShell backup-integrity tests. This is independent of the C# feature changes but makes the integrated pipeline stricter and currently red.

### 3.2 Required shared contract

Before integration, the following must remain true:

1. Package identity is the SHA-256 of the exact bytes currently stored and consumed, not a package ID, filename or publisher display name.
2. Signer evidence is cryptographically bound to those exact bytes and rechecked at request and approval time. A mutable file replacement must invalidate trust.
3. Applicability evidence is signed by an explicitly provisioned, independently verified source key and bound to the exact package hash, UpdateID/revision and endpoint profile. Missing trust configuration must block.
4. Deployment approval evaluates both signer trust and applicability; neither can substitute for the other. Administrator review notes cannot clear either blocker.
5. Manual job APIs report persisted queue/workflow state only. They must not imply endpoint contact, installation, restart or execution.
6. Backup and restore must verify file inventory, bytes and required security descriptors, and must fail closed before destructive restore if preconditions or rollback integrity cannot be demonstrated.
7. Audit writes for security-sensitive state transitions remain transactionally consistent with the state change where the current repository design supports that guarantee.

## 4. Review findings and blockers

### PB-ASG-001 — draft implementation exists; critical trust gaps remain

Issue #15 specifies exact-byte SHA-256 binding to verified Authenticode signer identity, persisted evidence integrity, request/approval revalidation, legacy-record handling and TOCTOU protection. Draft PR #18 now adds an evidence validator, revalidation calls and regression tests. However, the production Windows verifier still returns `SignerIdentityBoundToVerifiedSignature=false`; therefore the new validator rejects production verification and deployment remains fail-closed. The PR is not complete or independently accepted.

Review of the current PB-ASG-001 branch and PR description confirms the following remaining hazards:
- `SqlitePackageSignatureVerificationService.VerifyAsync` returns early for any artifact already marked `Verified`, fabricating successful boolean fields in the response while returning no signer identity and persisting no fresh evidence. The deployment-request repository currently adds an unconditional `AuthoritativePackageSignerBindingUnavailable` blocker, so this response is not sufficient to pass deployment, but the API result is misleading and must not be treated as proof.
- Persisted package trust currently consists of mutable artifact-row fields (`signature_status`, signer subject/thumbprint, timestamp and three booleans); the inspected path does not persist a separately integrity-protected evidence record containing exact artifact hash plus certificate identity/chain/trust details.
- Signature verification hashes the file before and after the Windows trust operation, but the verifier's file handle is closed before the service persists the decision. A replacement after verification and before persistence/request consumption is therefore not covered by that verifier session.
- `SqliteDeploymentRequestRepository.CreateAsync` reads the artifact's database metadata and trust booleans but does not re-open and hash the stored artifact at request creation; it intentionally blocks all requests with `AuthoritativePackageSignerBindingUnavailable`. Approval-time exact-byte revalidation must be added to the actual approval transition, not inferred from the stored `Verified` flag.
- Existing administrator review notes are explicitly append-only and cannot clear blockers or change request state. This is a useful boundary that the signer-binding implementation must preserve.

The current PR description explicitly retains fail-closed behavior. Remaining blockers include: (1) supported exact signer-to-signature association for embedded EXE/MSI/MSP and catalog CAB/MSU, including multi-signature cases; (2) independently protected evidence authenticity rather than an unkeyed SHA-256 digest/SQLite triggers; (3) eliminating the request-creation TOCTOU window with a verified artifact lease or equivalent race-safe recheck through persistence; (4) fresh trust/revocation policy verification; and (5) controlled Windows fixtures for trusted, untrusted, expired, revoked, malformed, dual-signed and catalog-signed artifacts. Current CI run #1031 is in progress on head `a92a18920e3bbfba77ac6c65ceb435f9760ffc46`; restore, JS syntax, PowerShell syntax/path safety and .NET build steps have passed, while the .NET test step is still running. Run #1029 was cancelled after the branch advanced; earlier CI success on a different SHA does not validate this head. The shared migration-24 collision with PB-ASG-002 is an additional integration blocker.

### PB-ASG-002 — code present, production trust not provisioned

PR #13 adds a detached signed evidence envelope, ECDSA validation, append-only evidence storage with an external HMAC key, source URI constraints and deployment-time revalidation. Its own PR description correctly states that production applicability remains disabled until an authoritative source, source identity, ECDSA public key and independent trust configuration are provisioned.

Static integration checks still required:
- Verify the configured trust anchor is provisioned and protected outside the SQLite database and repository.
- Verify invalid or partial configuration cannot accidentally register a permissive provider.
- Verify source identity and key rotation/revocation procedures are operationally defined.
- Verify deployment request creation and approval both consume the same exact package/update/profile binding.
- Verify conflict/supersession handling and audit semantics with the signer-binding implementation.

CI success is not independent security acceptance.

### PB-ASG-003 — successful CI, review not closed

PR #14 adds administrator-only list/detail endpoints, bounded filters, paging, credential redaction, persisted state display and concurrency tests. Its CI run succeeded. The repository's `Take` maximum of 101 is intentional: the endpoint requests `limit + 1` solely to calculate `hasMore`, then returns at most the public API limit of 100. This is not a contract mismatch and should not be changed to 100. Remaining acceptance checks include ownership boundaries, cancellation races, transactional audit consistency, redaction across all free-text fields and the no-execution wording; these are review checkpoints, not presumed passes.

### PB-ASG-004 — CI green; operational verification remains

The previous run #956 (run ID `53302770029`) failed in `Test-BackupIntegrity.ps1`; follow-up run #981 (run ID `53304340000`) passed all CI steps, including the PowerShell backup-integrity test, build and .NET tests. Follow-up commits `ce28a61bdacf6c0767b78d7e370b322089fe1d8b` and `2744f81331edcfc59ddb04987666e094ea27cca2` now update the ACL comparison to ignore Windows-generated defaulted/auto-inherited bookkeeping flags while preserving owner/group, ACL presence/protection, required inheritance semantics, ACE contents and valid resource-manager control data. The path assertion helper is also exported so the existing traversal tests invoke the real guard, and an explicit DACL-protection regression assertion was added. CI run #981 completed successfully on the new head. The prior failure was: JavaScript syntax, PowerShell syntax and path-safety checks passed; the backup-integrity test failed with:

`Directory security descriptor semantic verification failed: .`

The .NET build and tests were skipped because this earlier step failed. The branch CI is green on the corrected semantic comparison. This does not prove a real Windows Server/IIS recovery. Preserve ACL verification and complete the controlled restore/read-back, rollback-copy verification, inventory/hash checks, privilege/failure-path coverage and independent review required by issue #16.

## 5. Release blocker register

| ID | Severity | Blocker | Exit evidence |
|---|---|---|---|
| RB-01 | Critical | Exact signer-to-artifact binding is not implemented | Complete PB-ASG-001 module, adversarial tests, successful CI, independent security review |
| RB-02 | Critical | Authoritative applicability trust anchor/source is not provisioned | Independently verified source/key, protected configuration, source lifecycle and rotation evidence |
| RB-03 | High | PB-ASG-002 has not received independent security review or combined integration test | Review record and integrated request/approval regression results |
| RB-04 | High | PB-ASG-003 requires independent authorization, race, redaction and audit review | Review record and regression evidence covering ownership, cancellation races, redaction and transactional audit consistency |
| RB-05 | High | PB-REL-001 needs current-head CI confirmation, operational restore evidence and independent review | Controlled Windows restore/read-back, rollback-copy and inventory/hash evidence, plus independent review |
| RB-06 | High | No combined candidate has been built from all four workstreams | Integration branch, resolved diffs, full regression suite and CI against exact candidate SHA |
| RB-07 | High | No real Windows Server/IIS recovery drill is evidenced | Controlled restore drill with hashes, ACL/readiness checks, measured recovery and rollback evidence |
| RB-08 | High | No independent review/owner acceptance for security-critical modules | Recorded independent approvals; no self-acceptance by implementation author |
| RB-09 | Critical | PB-ASG-001 and PB-ASG-002 both use schema migration version 24 for different evidence tables; merge order can silently skip one table | Coordinated migration design that applies both schema changes in either order, with both-order and populated-v23 upgrade tests |

## 6. Verification record

Observed evidence:
- PB-ASG-001 latest PR head CI run [53306188709](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/53306188709): in progress on exact head `a92a18920e3bbfba77ac6c65ceb435f9760ffc46`; .NET build passed and tests are running.
- PB-ASG-002 latest PR head CI run [53305279150](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/53305279150): completed successfully on exact head `a43f1d6b1da0cbac95c4df9fb063eb8da14e3311`.
- PB-ASG-003 latest PR head CI run [53305672928](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/53305672928): completed successfully; 509 Application and 68 Web tests passed.
- PB-REL-001 latest PR #19 head is `659a6b6808804c29fe71206177efb62e4f04ca77`; CI run [53305949575](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/53305949575) succeeded on this exact head. Earlier run #981 passed on the prior head `2744f81331edcfc59ddb04987666e094ea27cca2`; it does not validate the new failure-path follow-up.
- No combined four-workstream candidate has been built or tested in this audit.
- No target Windows Server/IIS restore drill has been evidenced.
- No new test suite was run by this integration audit; the above are observed GitHub Actions results, not local execution claims.

## 7. Integration sequence

1. Complete PB-ASG-004 operational verification: CI is green on the ACL fix; perform a controlled Windows Server/IIS restore/read-back and validate rollback, inventory, hashes and ACLs.
2. Complete PB-ASG-001 signer-to-artifact binding before treating any package as deployment-trusted.
3. Close PB-ASG-002 trust provisioning and independent review; integrate it with signer binding in the single deployment preflight path.
4. Independently review PB-ASG-003; verify authorization, ownership, concurrency, audit and redaction. Preserve the intentional 101-row repository lookahead for a 100-row API page.
5. Build a combined integration candidate, resolve shared-file changes and run the complete regression/security/concurrency suite once the coherent integration is assembled.
6. Perform a controlled Windows Server/IIS restore drill and collect operational evidence.
7. Update production readiness only from verified evidence. Keep endpoint execution, scheduling and automation disabled unless their separate gates are met.

## 8. Governance and recommendation

- `main` has not been modified by this integration work.
- No workstream PR has been merged; no deployment has been performed.
- Security-critical changes require independent review. The implementation author must not self-approve.
- The current production-readiness register on main reports 0/8 production gates passed. This audit does not change that score.
- **Recommendation: do not merge or deploy.** Continue on isolated workstream branches, close RB-01 and RB-05 first, then perform the combined integration and independent review.

## 9. Addendum — live branch and CI revalidation (2027-01-02)

This addendum supersedes the head-SHA and CI-status snapshots above where they differ. Historical findings and release blockers remain in force unless explicitly closed here.

### 9.1 Current pull-request heads

| Workstream | PR | Current observed head | Draft / state | Latest exact-head CI |
|---|---:|---|---|---|
| PB-ASG-001 signer binding | #18 | `fa703ac9a20ec211d58c427f014d832c69260f73` | Draft / open | Run #1155 (`53308871628`) completed successfully on this exact head |
| PB-ASG-002 applicability | #13 | `92610ef22e12a704f5d464d1be941261a5d95551` | Open; ready for review | Run #1150 (`53308366345`) completed successfully on this exact head |
| PB-ASG-003 manual job management | #14 | `051ab250517f40c987c4fbafc4b7a7eddb848710` | Draft / open | Run #1061 (`53306637592`) completed successfully on this exact head |
| PB-REL-001 backup/restore | #19 | `49da462e736224278d8c539240de75fc07b544bf` | Draft / open | Run #1152 (`53308395113`) completed successfully on this exact head |
| PB-ARCH-001 integration register | #17 | `1f6d960a122d86d89516db740e551d8a10615220` | Draft / open | No exact-head CI result returned for this latest documentation commit |

### 9.2 Shared SQLite migration — initial collision mitigated; combined proof remains

PR #13 and PR #18 now each create their distinct evidence table and associated indexes/triggers with idempotent `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS` / trigger creation, even when schema marker 24 is already present. Both use `INSERT OR IGNORE` for the shared version-24 marker. PR #18 adds its HMAC columns at version 25. This removes the original failure modes in which one branch's marker 24 could suppress the other table's creation, or both blocks could fail by inserting duplicate version-24 markers.

The reciprocal regression coverage has advanced:
- PR #18 tests a database already marked version 24 with applicability evidence applied first, and asserts signer evidence, HMAC columns and append-only triggers are created with schema version 25.
- PR #13 now tests a database already marked version 25 with signer migration applied first, and asserts applicability evidence, its index and append-only triggers are still created without lowering the schema version. Its exact-head CI run #1150 passed.

This is a material mitigation, but not yet the full combined integration proof. The branches still need to be exercised together in both migration application orders against populated databases, including a populated v23 upgrade, already-v24 and v25 databases with the opposite evidence table absent, and repeated initialization. Keep RB-09 open until that combined-branch coverage is run on a coherent candidate. Do not merge the two branches into `main` as a substitute for that verification.

### 9.3 Current delivery decision

- **PR #13:** exact-head CI run #1150 is green. Its migration-order regression covers the signer-first version-25 case. Authoritative source/key provisioning, full profile-change and source lifecycle coverage, and independent security review remain release blockers.
- **PR #18:** latest head `fa703ac9a20ec211d58c427f014d832c69260f73` passed exact-head CI run #1155 (`53308871628`). The run completed successfully; the PR records 525 Application tests and 57 Web tests passed, alongside build, JavaScript syntax, PowerShell syntax and path-safety checks. The production Windows verifier still deliberately leaves exact signer binding false; supported signer-to-exact-signature association remains unimplemented, so production package promotion stays blocked. HMAC key custody/rotation, controlled Windows fixtures, combined migration-order testing and independent review remain required.
- **PR #14:** exact-head CI run #1061 is green; independent review remains outstanding. Its console reports persisted manual job state only and does not execute endpoint work.
- **PR #19:** exact-head run #1152 completed successfully, including Windows PowerShell 5.1 compatibility, path-safety, backup-integrity, Windows integration, build and .NET test steps. A successful CI run is not a substitute for a controlled Windows Server/IIS recovery drill and independent review.
- **PR #17:** remains a draft integration register, not an integrated candidate. Its latest documentation-only head is `1f6d960a122d86d89516db740e551d8a10615220`; no exact-head CI result has been returned. No combined branch has been built or tested.
- No PR was merged, `main` was not changed, and no endpoint execution or deployment was authorized by this audit.

**Recommendation remains: do not merge or deploy.** Finish the outstanding trust and operational gates, execute the combined migration-order tests on a coherent integration candidate, and retain independent review and recovery evidence.


## 10. Addendum — live revalidation after subsequent agent commits (2027-01-02)

This section supersedes earlier head and CI snapshots above where they differ. It does not close any independent-review, operational, or production gate.

### 10.1 Current workstream evidence

| Workstream | PR | Observed head | Exact-head CI | Current assessment |
|---|---:|---|---|---|
| PB-ASG-002 applicability | #13 | `92610ef22e12a704f5d464d1be941261a5d95551` | Run #1147 (`53308366345`) passed | Code and CI evidence present; authoritative trust provisioning, key lifecycle, remaining profile-change coverage and independent review remain open. |
| PB-ASG-003 manual job management | #14 | `051ab250517f40c987c4fbafc4b7a7eddb848710` | Run #1061 (`53306637592`) passed | 577 tests passed; independent review remains outstanding. |
| PB-ASG-001 signer evidence | #18 | `fa703ac9a20ec211d58c427f014d832c69260f73` | Run #1161 (`53308871628`) passed | Production verifier still does not establish exact signer-to-signature binding; promotion remains fail-closed. |
| PB-REL-001 backup/restore | #19 | `6c2e2ecd730ec80bc6a758ddc57f0f9fc61b1041` | Run #1169 (`53309620941`) was in progress at this observation; earlier runs #1166 and #1167 were cancelled | A no-follow Windows handle-based audit appender has been added and documentation now states the parent-directory ACL trust boundary. Do not claim the new head is CI-green until run #1169 completes successfully. No real Windows Server/IIS recovery drill is evidenced. |
| PB-JOB-001 migration reconciliation | #20 | `b17a6f76045bc716e84b77c7830c5969c75dbfcc` | Run #1163 (`53309371163`) passed | Adds idempotent reconciliation for both evidence schemas and signer HMAC columns, with partial-v24/v23 evidence-state regression cases. Independent review and coherent combined-branch validation remain required. |
| PB-ARCH-001 integration register | #17 | `a0448638ba5d0f2dca76083f1bc143bd965bc58d` | Run #1162 (`53309304928`) passed | This PR remains a register only; it is not a combined integration candidate. |

### 10.2 PR #19 audit append hardening

The latest observed PR #19 implementation replaces path-based `AppendAllText` with a Windows native handle-based appender. It opens the final component with `FILE_FLAG_OPEN_REPARSE_POINT`, inspects attributes through the opened handle, rejects reparse points/directories, and writes and flushes through that same handle. This addresses the final-component check/open redirection race identified in review.

The code and documentation retain an important boundary: the audit directory and its ancestors must be protected by restrictive ACLs against untrusted concurrent writers. The audit file is not tamper-proof, and the manifest is not authenticated against an attacker able to replace both backup contents and manifest. Review the final implementation and Windows tests independently; do not infer race-proof protection for parent-directory replacement or general log authenticity.

### 10.3 PR #20 migration reconciliation

PR #20 introduces a shared transactional reconciliation path that creates both evidence schemas idempotently, ensures signer HMAC columns exist, preserves existing evidence rows, and records migration 26. Its CI run #1163 passed on the observed head.

This is a material response to the PR #13/#18 migration collision, but the isolated PR #20 tests are not yet proof that the exact PR #13, #18 and #20 code combined in one candidate works in both application orders against representative populated databases. Keep the migration integration blocker open until that combined test is run and independently reviewed. Do not treat PR #20 as an accepted migration merely because its own CI passes.

### 10.4 Delivery decision

- PR #13, #14, #18 and #20 have successful exact-head CI evidence at their observed heads.
- PR #19's latest observed head has a new CI run in progress; cancelled earlier runs do not validate that head.
- PR #18 remains production fail-closed pending supported exact signer-to-signature association and controlled Windows validation.
- PR #13 remains blocked on authoritative trust provisioning and independent review.
- PR #14 remains blocked on independent review.
- PR #19 remains blocked on final-head CI, independent review and a controlled Windows Server/IIS recovery drill.
- PR #20 remains blocked on independent review and combined migration validation.
- No integrated candidate combining the workstreams has been built or tested in this observation.
- No PR is merged, `main` is unchanged by this register update, and no endpoint execution or deployment is authorized.

**Recommendation: do not merge or deploy.** Continue isolated work, validate the latest PR #19 head, perform combined migration testing, and obtain independent review and operational evidence before changing the readiness decision.


### 10.5 Integration ancestry and ownership coordination

PR #20 is based on main commit `0970705f925402c7c0f0b547f38b24338d169953`, which is six commits ahead of the `2b853ef329e9782ec6e6fc7612148d41fc828484` base used by PR #13 and PR #18. The six intervening commits add the agent work-queue documents; the PR #20 migration code is not itself a combined PR #13/#18 integration. Compare results show the PR #20 branch and each feature branch have diverged from their common base. A coherent integration candidate must explicitly reconcile these branch histories and the shared `SqliteSchemaInitializer.cs`; do not infer compatibility from the standalone PR #20 CI run.

The agent queue introduced on the PR #20 branch assigns PB-JOB-001 exclusive ownership of migration numbering/initializer changes while active, and requires PB-JOB-002/#18 and PB-JOB-004/#13 to coordinate schema work through that owner. Avoid parallel migration edits. PB-JOB-005 is a read-only independent review of PR #14 and must be performed by someone who did not author PR #14; implementation authors must not self-review or self-approve.


### 10.6 PR #19 follow-up — concurrent audit-path replacement test

PR #19 advanced after the preceding snapshot to head `929c065b76b2b0a2b9fdcaafe0d585162e128655`. The new commit adds a Windows race test that repeatedly swaps the audit destination between a symbolic link and a regular file while audit writes use the native no-follow handle appender. The test asserts that the external symlink target remains unchanged.

No workflow run was returned for this exact head at the time of this update. Run #1169 (`53309620941`) targets the prior head `6c2e2ecd730ec80bc6a758ddc57f0f9fc61b1041` and must not be counted as validation of the new race test. The PR remains draft. Require exact-head CI and inspect that the race test demonstrates both safe rejection and successful ordinary-file appends; an unchanged external target alone could pass if the test never reaches a successful append. Do not claim the race is fully proven until the test is reliable on both supported PowerShell engines.


### 10.7 Live status refresh — 2027-01-02

The following is the latest observed state after the previous addenda. Exact-head CI status is listed separately from older successful runs.

| PR | Latest observed head | Exact-head CI observation | Notes |
|---|---|---|---|
| #13 | `0707321ad3df89203c90f1728188dbc50d961a8d` | Run #1204 (`53310783113`) passed | Latest commit clarifies external HMAC key-ring rotation while preserving the fixed-width 64-character database MAC format. Trust provisioning and independent review remain open. |
| #14 | `051ab250517f40c987c4fbafc4b7a7eddb848710` | Run #1061 (`53306637592`) passed | No new code head observed; independent review remains outstanding. |
| #17 | `b2acc736d4ef855bbdbf2c7b1204ae1325687ec5` | Run #1176 (`53309823798`) passed | Register update itself is CI-validated. This remains a documentation register, not a combined candidate. |
| #18 | `f6a0596e5c31d41f8ac6139ff14ad0b739494887` | Run #1220 (`53312055202`) queued at observation | Previous run #1215 targets older head `ae50f45...`; do not use it as validation of the latest head. The latest code still needs proof of production exact signer-to-signature association. |
| #19 | `d6f5b9c18a42f5665065e06f0a0fbaa724cfec26` | Run #1218 (`53311948291`) in progress | Includes positive ordinary-file append and negative reparse-point rejection controls in the race harness. Await exact-head CI completion. |
| #20 | `611da57e09b80196c48ff1c032d3bb3a5a295853` | Run #1219 (`53311966970`) in progress | Previous run #1217 failed: 508/509 Application tests passed; migration reconciliation test failed at line 469 (expected 1, actual 0). A fixture-control-flow defect was identified: the v25 branches are shadowed by earlier pattern branches, so the v25 fixtures execute the v24 setup. This was reported in PR conversation comment #8309282507. Require corrected v24/v25 fixtures and a clean exact-head rerun. |

### 10.8 Current delivery gates

1. PR #20's migration test must genuinely model v24 and v25 independently, preserve populated rows in both migration orders, and pass on the latest head. The earlier failing run must remain visible in the evidence history.
2. PR #19 must finish run #1218 successfully on its latest head. A green result does not replace independent review or the controlled Windows Server/IIS recovery drill.
3. PR #18 must finish run #1220 on its latest head and still demonstrate exact signer-to-exact-signature binding in the production verifier; catalog fixture success alone is not that proof.
4. PR #13 and PR #14 still need independent review; PR #13 additionally needs external trust-source/key provisioning evidence.
5. A coherent isolated integration candidate combining the current feature work and migration reconciliation has not yet been built and validated. Do not treat PR #20's isolated CI as combined-branch proof.

No merge or deployment is authorized by this register update. No endpoint execution or production recovery exercise is claimed.


### 10.9 PR #18 signer-binding scope correction

The latest inspected PR #18 source now implements an embedded Authenticode signer-binding path for single-signer, single-signature EXE/MSI/MSP packages: the verifier performs WinVerifyTrust on signature index 0, rejects secondary embedded signatures and ambiguous/multi-signer PKCS#7 messages, and reads the sole PKCS#7 signer certificate from the same package file while the artifact handle prevents write/delete sharing. The result sets `SignerIdentityBoundToVerifiedSignature` only when that embedded path returns a signer. This supersedes earlier statements in this register that the production verifier always leaves the binding flag false.

Catalog CAB/MSU binding remains explicitly disabled: the catalog verifier can establish Windows trust and inspect the catalog PKCS#7 signer, but returns `SignerIdentityBoundToVerifiedSignature = false` until controlled catalog-member-to-catalog-signature fixtures prove the association. Therefore CAB/MSU promotion remains fail-closed. Multi-signer and secondary embedded signature packages also remain fail-closed. PR #18 latest head `f6a0596e5c31d41f8ac6139ff14ad0b739494887` is under exact-head CI run #1220 (`53312055202`); no success is claimed until it completes. The latest commit bounds Windows SDK fixture tool and verifier execution timeouts.

The remaining PR #18 gates are exact-head CI completion, controlled catalog fixtures and adversarial Windows package coverage, external production HMAC key provisioning/custody/rotation/recovery, supported Windows Server compatibility validation, and independent security review. Embedded single-signer binding implementation progress should not be generalized to catalog packages or treated as full production acceptance.


### 10.10 Latest CI completion observations — 2027-01-02

- PR #19 latest head `d6f5b9c18a42f5665065e06f0a0fbaa724cfec26`: exact-head run #1218 (`53311948291`) completed successfully. The log records 508/508 Application tests and 57/57 Web tests passing; PowerShell 5.1 compatibility, path safety, backup integrity, and backup/restore Windows integration script steps passed. This is CI evidence only; the Windows integration script uses a simulated WebAdministration module and is not a controlled IIS Server recovery drill.
- PR #20 latest head `611da57e09b80196c48ff1c032d3bb3a5a295853`: exact-head run #1219 (`53311966970`) completed successfully, with 509/509 Application tests and 57/57 Web tests passing. However, code inspection still finds the v25 fixture branches shadowed by earlier pattern-matching branches. Therefore the green run does not yet demonstrate true v25 migration-state coverage; the correction requested in PR comment #8309282507 remains required.
- PR #18 latest head `f6a0596e5c31d41f8ac6139ff14ad0b739494887`: exact-head run #1220 (`53312055202`) remains in progress; build has passed and the test step is running at this observation.
- PR #17 register head `e55180322b5ac1740a760bb2b9c8e9d4764c67c4`: exact-head run #1222 (`53312155238`) is in progress. The previous #1176 success is for the preceding head and is not a substitute.

No independent reviews were present for PR #19 or PR #20 at this observation. All affected PRs remain draft. Continue to require independent review, combined migration testing, and operational recovery evidence before acceptance.


### 10.11 PR #21 combined applicability + manual-job validation

A new isolated integration check is available in PR #21: [PB-ASG-002 + PB-ASG-003 combined validation](https://github.com/ashalseef-ui/PATCHBOLT.ai/pull/21).

- Exact head: `e5fe2124ca91e09276b986081d04b7a10591679d`.
- Exact-head CI run #1210 (`53311150449`) passed: 538/538 Application tests and 68/68 Web tests; build, JavaScript syntax, PowerShell syntax and path-safety checks passed.
- Composition is based on PR #14 head `051ab250517f40c987c4fbafc4b7a7eddb848710`, with PR #13 changes overlaid and the shared `wwwroot/index.html` manually composed.
- This is meaningful combined validation for PR #13 + #14 only. It excludes PR #18/#20 signer evidence and migration work and PR #19 backup/restore. It is not the full integration candidate and has no independent review recorded.

### 10.12 Corrections to migration and latest-head claims

PR #20 exact-head run #1219 passed on `611da57e09b80196c48ff1c032d3bb3a5a295853` (509 Application + 57 Web tests), but the v25 fixture branches are shadowed by preceding pattern matches and therefore do not actually construct v25 states. The issue is documented in PR comment #8309282507. Treat v25 migration-order coverage as **not yet demonstrated** despite the green CI result.

PR #19 advanced to `b1aa3fcfef184e4e6004de50df7a978a683578c7`; run #1224 is in progress on that head. PR #18 remains at `f6a0596e5c31d41f8ac6139ff14ad0b739494887`; run #1220 is in progress. PR #17 register head `c836a1b81d49d5389cd7ae3c431232c7fc151d39`; run #1225 is in progress. Previous successful runs do not validate these later heads.
