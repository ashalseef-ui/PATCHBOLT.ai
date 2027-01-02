# PB-JOB-003 — Enterprise Backup/Restore Hardening

**Priority:** P1 — recovery acceptance blocked. **Status:** READY. **Related:** Issue #16, PR #19.

## Context
Current-head CI has passed, but review found remaining gaps: restore audit-path reparse-point protection and lack of tests exercising the complete destructive restore orchestration. No real Windows Server/IIS recovery drill has been performed.

## Required work
1. Inspect current main and PR #19 head, scripts, path-safety helpers, tests and latest CI.
2. Protect restore audit file and parent from symlink/junction/reparse-point redirection. Validate immediately before use; reject unsafe paths and add regression tests.
3. Add an isolated orchestration harness invoking Restore-PatchBolt.ps1 with mocked IIS/WebAdministration and Robocopy boundaries.
4. Exercise pool-stop timeout, Robocopy failure, ACL failure, post-copy inventory/hash mismatch, audit failure, successful restart and restart failure. Verify every failure's final IIS state and that failure never reports success.
5. Prove rollback-copy mismatch/interruption prevents destructive /MIR restore.
6. Cover SACL privilege absence, owner/group restore failures, null-vs-present ACLs, inheritance/protection differences and reparse-point insertion between validation and use.
7. Review path overlap, missing/empty destination, duplicate/case-colliding manifest paths, unexpected nested directories and audit-write failure.
8. Keep manifest-authenticity limitation explicit: hashes do not authenticate a manifest if both manifest and data can be replaced.
9. Do not claim off-host/immutable retention, encryption or real recovery success unless implemented and operationally verified.
10. Complete coherent module, then run all relevant PowerShell and .NET tests together, fix, rerun and verify CI on exact final SHA.

## Acceptance
- No destructive restore before independent rollback-copy verification.
- Audit cannot be redirected outside protected location.
- Orchestration failure paths have automated coverage.
- ACL checks are semantic and privilege-aware; required sections are never silently skipped.
- Failed restore never reports success; IIS final state is deterministic and documented.
- Exact final SHA has green CI and independent review. Real recovery drill remains a separate operational gate.

## Forbidden
Do not weaken ACL checks, trust Robocopy exit status as integrity proof, auto-delete failed recovery artifacts, or claim an unperformed recovery drill.

## Deliver
Focused PR, fault-state matrix, path-safety rationale, final SHA, matching CI and explicit operational limitations.

## Progress
- Claim: unclaimed
- Agent:
- Started UTC:
- Branch:
- Current SHA:
- Notes:
