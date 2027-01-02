# PB-JOB-002 — Authoritative Package Signer Binding Hardening

**Priority:** P0 — deployment promotion remains blocked. **Status:** READY. **Related:** Issue #15, PR #18, PB-JOB-001.

## Context
Signer evidence persistence and fresh revalidation exist, but the Windows verifier deliberately leaves SignerIdentityBoundToVerifiedSignature=false. Evidence authenticity currently uses an unkeyed digest plus SQLite triggers. Request creation has a TOCTOU concern because verified artifact bytes are not held under a lease through request persistence.

## Required work
1. Inspect current main and PR #18 head, code, tests and CI before editing.
2. Implement a scoped artifact verification lease (or equivalent) so exact bytes cannot be replaced between verification and deployment-request commit. Document Windows file-sharing semantics and fail closed where unsupported.
3. Add a replacement-race regression test proving request creation cannot persist a request for bytes different from those verified.
4. Implement externally protected evidence authenticity (HMAC/signature), with key ID/version, provisioning, verification, rotation, recovery and missing-key failure behavior. Key material must remain outside SQLite and source control.
5. Implement exact signer-to-accepted-signature association only for formats and cases actually supported: embedded EXE/MSI/MSP and catalog CAB/MSU paths. Handle dual/multiple signatures and catalog association explicitly. Unsupported or ambiguous cases remain blocked.
6. Validate persisted trust result, revocation facts and policy against fresh verifier output and active configuration.
7. Add controlled Windows coverage for trusted, untrusted, expired, revoked, malformed, dual-signed, catalog-signed, catalog replacement and signer rotation.
8. Coordinate schema changes through PB-JOB-001. Do not independently change migration numbering/initializer.
9. Legacy Verified rows without authoritative evidence remain unbound and blocked. Do not infer binding from old thumbprints.
10. Finish coherent module before running relevant tests; fix, rerun and verify CI on exact final SHA.

## Acceptance
- Request/approval require fresh evidence bound to exact artifact bytes and current policy.
- Artifact replacement between verification and commit is prevented or detected.
- DB-only tampering cannot forge evidence because key material is independently protected.
- Unsupported formats fail closed; audit contains no secrets.
- Exact final SHA has green CI and independent security review.

## Forbidden
Do not use SHA-1 as authoritative identity; trust subject name/thumbprint/allowlist alone; weaken AuthoritativePackageSignerBindingUnavailable; set the binding flag based on assumptions; or store HMAC keys in SQLite, source code or ordinary appsettings.

## Deliver
Focused PR, adversarial tests, format support matrix, key provisioning/rotation/recovery design, final SHA and matching CI. State all remaining limitations.

## Progress
- Claim: unclaimed
- Agent:
- Started UTC:
- Branch:
- Current SHA:
- Notes:
