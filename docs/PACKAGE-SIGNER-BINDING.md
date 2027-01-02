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

The deployment request repository runs this check when a request is created and again immediately before approval. A missing validator, incomplete evidence, hash mismatch, signer mismatch, revoked publisher or failed trust check blocks the operation.

The manual signature-verification endpoint no longer reports a cached Verified record as a fresh successful verification. Verified package rows remain immutable.

## Important fail-closed behavior

PackageSignatureVerificationResult now includes SignerIdentityBoundToVerifiedSignature. Its default is false.

The current WindowsAuthenticodePackageSignatureVerifier does not set this flag to true. Its signer extraction still relies on WinTrust provider-state helper APIs whose stability and exact certificate-to-signature association are not established to the required production standard in this repository's existing research notes.

Therefore, the current production verifier cannot promote a package to Verified through this branch. It returns a fail-closed signer-binding rejection even if Windows accepts the signature. Test doubles can set the flag to true only to exercise the downstream persistence and revalidation behavior.

Do not remove this gate or set the flag to true in production until a supported Windows implementation proves the signer certificate belongs to the exact signature accepted by WinVerifyTrust. The embedded EXE/MSI/MSP path and the CAB/MSU catalog path need separate controlled Windows fixtures and adversarial validation.

## Remaining PB-ASG-001 blockers

This branch is not a completed production signer-binding implementation yet. The following work remains:

- Implement and validate a supported exact signer-to-signature association for EXE/MSI/MSP.
- Implement and validate the separate catalog-signer association for CAB/MSU.
- Persist the full certificate evidence required by the issue, including issuer, serial number, validity period and chain/revocation details.
- Add an independently protected integrity mechanism for persisted signer evidence. Existing SQLite immutability triggers are application/database consistency controls, not protection against a privileged actor who can alter the database file or schema.
- Add controlled Windows integration tests for trusted, untrusted, expired, revoked, malformed, dual-signed and catalog-signed artifacts.
- Verify behavior on the intended Windows/IIS host.
- Run the full test suite and CI against the final branch SHA.

## Safety boundary

This work does not execute installers, contact endpoints, schedule deployments or change endpoint state. Approval remains an administrative workflow state only. No deployment execution capability is added by this module.
