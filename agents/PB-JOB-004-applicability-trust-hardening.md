# PB-JOB-004 — OS/Build Applicability Trust Hardening

**Priority:** P1 — production applicability remains disabled. **Status:** READY. **Related:** PR #13, PB-JOB-001.

## Context
PR #13 provides signed-JSON evidence validation. It is a generic signed-JSON HTTPS adapter, not a Microsoft WSUS Server-Server implementation or proof of an authoritative Microsoft source. Source/key provisioning, independent trust verification, HMAC key lifecycle and some approval-time race/profile-change tests remain outstanding.

## Required work
1. Inspect current main and PR #13 head, provider, trust config, persistence, approval revalidation, tests and latest CI.
2. Describe the generic signed-JSON adapter accurately. Do not label it WSUS or Microsoft-authoritative.
3. Define source identity and signing-key bootstrap that can be independently verified. Do not invent trusted key material or treat operator attestation as independent proof.
4. Implement external evidence-authentication key provisioning, key identifiers, rotation, recovery and missing-key behavior. Keys must remain outside SQLite and source control.
5. Test invalid/rotated/revoked keys, stale/future evidence, source identity mismatch, replay, duplicate/conflicting claims and tampering.
6. Complete approval-time race tests and deployment-repository integration tests for endpoint-profile changes, current AD identity baseline and scan freshness.
7. Coordinate schema work through PB-JOB-001. Do not independently renumber migrations.
8. Keep production applicability disabled until authoritative source and trust configuration are independently verified and provisioned.
9. Finish coherent module, run relevant tests together, fix, rerun and verify CI on exact final SHA.

## Acceptance
- Evidence binds exact package SHA-256 and update identity/revision.
- Source identity, signing key, validity and revocation are verified under explicit policy.
- External keys support controlled rotation/recovery and are never stored beside DB.
- Approval revalidates current endpoint identity/profile facts.
- Provider capabilities are described truthfully; no false WSUS/Microsoft authority claim.
- Production activation remains default-off pending independent trust establishment.
- Exact final SHA has green CI and independent security review.

## Forbidden
Do not invent/embed Microsoft signing keys, enable production via a boolean or operator attestation, treat HTTPS alone as source authority, store HMAC keys in SQLite/source/appsettings, or bypass admin review for ambiguous evidence.

## Deliver
Focused PR, adversarial tests, trust bootstrap and rotation/recovery design, provider capability statement, final SHA and matching CI.

## Progress
- Claim: unclaimed
- Agent:
- Started UTC:
- Branch:
- Current SHA:
- Notes:
