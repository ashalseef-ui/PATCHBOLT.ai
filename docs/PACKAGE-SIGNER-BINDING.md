# PB-ASG-001 — Package signer evidence and deployment revalidation

## Scope implemented on this branch

This branch adds a server-side package signer evidence validator used by deployment request creation and approval.

For each validation, the validator:

1. Loads the package artifact by its immutable identifier.
2. Recomputes SHA-256 and size from the stored package bytes.
3. Resolves the content-addressed package path and rejects path traversal or reparse points.
4. Invokes the Windows signature verifier against the exact stored path, recorded SHA-256 and recorded size.
5. Requires the verifier to explicitly assert that the signer certificate is bound to the exact signature accepted by the Windows trust provider.
6. Requires a SHA-256 signer certificate fingerprint and compares it with the persisted fingerprint and signer subject.
7. Rechecks the current, non-revoked publisher allowlist for that fingerprint and package extension.
8. Writes an audit event for accepted and rejected revalidation outcomes.

The deployment request repository runs this check when a request is created and again immediately before approval. Request creation and approval both recheck the package row, active publisher allowlist and signer-evidence digest inside their SQLite write transaction. Both rehash the exact package file while holding a read-only handle that denies write/delete sharing through the commit, closing the database-state and file-replacement window. Fresh Windows signer evidence is limited to a two-minute age and future-dated results are rejected. A missing validator, incomplete evidence, hash mismatch, signer mismatch, revoked publisher or failed trust check blocks the operation.

The manual signature-verification endpoint no longer reports a cached Verified record as a fresh successful verification. Verified package rows remain immutable.

## Important fail-closed behavior

PackageSignatureVerificationResult now includes SignerIdentityBoundToVerifiedSignature. Its default is false.

The current WindowsAuthenticodePackageSignatureVerifier does not set this flag to true. It dynamically resolves the WTHelper provider-state helper APIs from wintrust.dll as Microsoft documents. It validates the provider structure sizes and requires exactly one signer in the trust-provider state rather than silently choosing signer zero from a multi-signer object. Microsoft documents those APIs as potentially altered or unavailable in later Windows versions and recommends .NET Framework for Authenticode verification. The current application targets modern .NET, and this repository has not yet established a supported, version-stable extraction contract or completed controlled Windows integration tests. The code therefore captures certificate metadata but deliberately does not assert that the signer binding is authoritative. See Microsoft's [WTHelperProvDataFromStateData documentation](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-wthelperprovdatafromstatedata) and [WTHelperGetProvSignerFromChain documentation](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-wthelpergetprovsignerfromchain).

Therefore, the current production verifier cannot promote a package to Verified through this branch. It returns a fail-closed signer-binding rejection even if Windows accepts the signature. Test doubles can set the flag to true only to exercise the downstream persistence and revalidation behavior.

Do not remove this gate or set the flag to true in production until a supported Windows implementation proves the signer certificate belongs to the exact signature accepted by WinVerifyTrust. The embedded EXE/MSI/MSP path and the CAB/MSU catalog path need separate controlled Windows fixtures and adversarial validation.

## Remaining PB-ASG-001 blockers

This branch is not a completed production signer-binding implementation yet. The following work remains:

- Implement and validate a supported exact signer-to-signature association for EXE/MSI/MSP.
- Implement and validate the separate catalog-signer association for CAB/MSU.
- Complete a supported signer extraction path and controlled Windows tests before setting the authoritative binding assertion.
- Persist the signer certificate SHA-256, subject, issuer, serial number, validity interval, signature kind, verified signature index, Windows trust result, revocation policy, actor and capture time in an append-only evidence table. The evidence row is written atomically with the package trust decision and checked again during deployment revalidation.
- The evidence row includes an HMAC-SHA256 generated from a 256-bit key held outside SQLite, plus a SHA-256 digest and SQLite no-update/no-delete triggers. The HMAC key is configured through `PATCHBOLT_PACKAGE_SIGNER_EVIDENCE_HMAC_KEYS` as semicolon-separated `keyId=Base64Key` entries and `PATCHBOLT_PACKAGE_SIGNER_EVIDENCE_HMAC_ACTIVE_KEY_ID` as the active key ID. Missing or invalid key configuration prevents readiness and package promotion. For rotation, add a new 256-bit key, switch the active key ID, and retain prior key IDs until all evidence signed with them is no longer needed. Back up the external key set securely; losing an old key makes its evidence unverifiable and therefore blocks use. Never store these key values in SQLite or logs.
- Add controlled Windows integration tests for trusted, untrusted, expired, revoked, malformed, dual-signed and catalog-signed artifacts, including compatibility coverage across supported Windows Server versions.
- Verify behavior on the intended Windows/IIS host.
- Run the full test suite and CI against the final branch SHA.

## Safety boundary

This work does not execute installers, contact endpoints, schedule deployments or change endpoint state. Approval remains an administrative workflow state only. No deployment execution capability is added by this module.
