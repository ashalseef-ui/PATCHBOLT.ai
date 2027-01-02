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
| PB-ASG-001 signer binding | #18 | `7ccb18371cf9e4cb341b60273edb5c7d2f0b2f5c` | Draft / open | No run returned for this exact head at recheck; earlier run #1129 was on a preceding head and is not evidence for this SHA |
| PB-ASG-002 applicability | #13 | `5636f7eb5749eb0e0c4fee8d1e0ab704f67d7d3f` | Ready for review / open | Run #1130 (`53307705396`) completed successfully on this exact head |
| PB-ASG-003 manual job management | #14 | `051ab250517f40c987c4fbafc4b7a7eddb848710` | Draft / open | Run #1061 (`53306637592`) completed successfully on this exact head |
| PB-REL-001 backup/restore | #19 | `c51d52bc3c57082d5fb8382be5b65af31cf1538b` | Draft / open | Run #1140 (`53307970052`) was in progress at recheck; do not infer success |
| PB-ARCH-001 integration register | #17 | `ad0f75e9130ad1c21f7c85fdac6a6a21b29bf4dc` | Draft / open | Run #1043 (`53306385942`) completed successfully on this exact head |

### 9.2 Migration collision — remains open

The earlier collision finding is **not closed**. PR #13 and PR #18 still originate from independently developed schema changes that both claim migration version 24 for different evidence tables. The missing-brace compile issue previously observed on intermediate heads is no longer present in the latest PR #13 head; PR #13's exact-head CI run #1130 passed. PR #18 has advanced again since its prior CI run, and no exact-head CI result was returned for its current SHA.

Do not merge either branch into the other or into `main` until migration ownership and ordering are resolved. Required proof remains: both migration application orders, populated-v23 upgrade, already-v24 upgrade with the other evidence table absent, and repeat-startup idempotency. A green PR #13 CI run alone does not test the combined migration sequence.

### 9.3 Current delivery decision

- PR #13: exact-head CI is green, but authoritative source/key provisioning and independent security review remain release blockers.
- PR #18: draft remains fail-closed; exact-head CI evidence is missing at this recheck. Signer-to-exact-artifact association and evidence authenticity remain unaccepted.
- PR #14: exact-head CI is green; independent review remains outstanding. Its UI reports persisted manual job state only and does not execute endpoint work.
- PR #19: latest exact-head CI was still running at recheck; controlled Windows Server/IIS recovery evidence and independent review remain outstanding.
- PR #17: remains a draft integration register, not an integrated candidate. No combined branch has been built or tested.
- No PR was merged, `main` was not changed, and no endpoint execution or deployment was authorized by this audit.

**Recommendation remains: do not merge or deploy.** Obtain exact-head CI for PR #18, close the shared migration design with both-order regression tests, and retain independent review and operational recovery gates.
