# PB-ASG-001 — Package signer evidence and deployment revalidation

## Implemented evidence path

This branch adds a server-side package signer evidence validator used at deployment request creation and again immediately before approval.

For each validation, the service:

1. Loads the immutable package artifact and recomputes its SHA-256 and byte length.
2. Resolves its content-addressed path and rejects traversal or reparse-point redirection.
3. Invokes the Windows verifier against the exact stored file and expected hash/size.
4. Requires an explicit signer-to-verified-signature binding assertion.
5. Requires the signer certificate SHA-256 fingerprint and compares it with persisted evidence.
6. Rechecks the current, non-revoked publisher allowlist for that fingerprint and package extension.
7. Revalidates evidence freshness, evidence digest, external HMAC, certificate identity, and artifact bytes.
8. Audits accepted and rejected revalidation outcomes.

Request creation and approval recheck the package row, signer-evidence digest, and active publisher allowlist inside the SQLite write transaction. The exact package file is rehashed while held by a read-only handle that denies new write/delete sharing through commit. Fresh signer evidence is limited to two minutes; future-dated evidence is rejected. Missing validation, incomplete evidence, hash mismatch, signer mismatch, revoked publisher, or failed Windows trust blocks the operation.

The manual signature-verification endpoint no longer treats a cached `Verified` record as a fresh successful verification. Verified package rows remain immutable.

## Windows signer association

### Embedded EXE/MSI/MSP

The production embedded-signature path now uses documented Windows APIs rather than the undocumented `WTHelper*` provider-state helpers:

- `WinVerifyTrust` validates signature index 0 with `WINTRUST_SIGNATURE_SETTINGS`.
- The verifier rejects packages containing secondary embedded signatures until every signature can be evaluated under publisher policy.
- `CryptQueryObject` reads the embedded PKCS#7 message from the exact package file.
- `CryptMsgGetParam` requires exactly one PKCS#7 signer and returns its `CERT_INFO`.
- `CertFindCertificateInStore` resolves the signer certificate from that message's certificate store by issuer and serial number.
- The signer certificate identity is then bound to the only embedded signature that WinTrust accepted. Ambiguous, malformed, missing, or multi-signer messages fail closed.

A Windows Server 2025 CI integration test verifies a real Microsoft-signed `dotnet.exe`, asserts the extracted signer fingerprint, and asserts the exact-signature binding flag. A modified copy is rejected.

A second CI integration test locates an installed Windows DriverStore catalog and one of its member files, copies the member bytes to a temporary `.cab` path, and exercises the catalog trust/PKCS#7 signer extraction path. It asserts the catalog trust result and signer certificate are present while the binding flag remains false, then modifies the copied member and verifies that the catalog no longer validates it. This is a real installed catalog-member fixture, but the copied member is not a valid CAB/MSU container; it does not replace controlled CAB/MSU package fixtures. Neither test is a Windows Server/IIS recovery or production-host drill.

### Catalog CAB/MSU

The catalog path validates the exact package hash against a Windows catalog and reads the signer certificate from the exact catalog PKCS#7 file using `CryptQueryObject` / `CryptMsgGetParam`. The catalog file is held read-only while trust validation and signer extraction run, and its hash is checked before and after.

**Catalog signer binding is deliberately not asserted yet.** The verifier returns `SignerIdentityBoundToVerifiedSignature = false` for catalog packages, so CAB/MSU package promotion remains fail-closed until controlled catalog fixtures prove the catalog member-to-catalog-signature-to-signer association across supported Windows Server versions.

Multi-signer PKCS#7 messages are rejected. Secondary embedded signatures are rejected. The current evidence model intentionally supports one publisher identity only.

## Trust, integrity, and key custody

Windows trust is checked using WinVerifyTrust with whole-chain revocation checking and non-interactive UI settings. The verifier records the trust outcome and revocation policy; the signer certificate evidence includes SHA-256, subject, issuer, serial number, and validity interval.

Signer evidence is append-only in SQLite and protected by a canonical SHA-256 digest plus HMAC-SHA256. The HMAC key is external to SQLite and must be 256 bits. Configuration:

- `PATCHBOLT_PACKAGE_SIGNER_EVIDENCE_HMAC_KEYS`: semicolon-separated `keyId=Base64Key` entries.
- `PATCHBOLT_PACKAGE_SIGNER_EVIDENCE_HMAC_ACTIVE_KEY_ID`: active key ID.

Retain prior key IDs while evidence signed by them remains in use. Losing a historical key makes its evidence unverifiable and blocks its use. Missing or invalid key configuration prevents readiness and package promotion. Never store HMAC key material in SQLite or logs.

Request creation and approval revalidate evidence, artifact hash/size, current allowlist, and the exact file bytes inside their respective transactions. The verifier does not execute installers, contact endpoints, schedule deployments, or change endpoint state.

## Windows compatibility matrix

The branch adds `.github/workflows/windows-authenticode-matrix.yml`, which runs the embedded signer, catalog-member, and verifier ABI tests on GitHub-hosted `windows-2022` and `windows-2025` runners. Matrix run #4 passed all 9 selected tests on each runner at head `d22e05099b9d2cdd2922b4b8336dfd33af864dcf`. These are hosted Windows Server 2022/2025 runner images, not customer Windows Server/IIS hosts.

## Verification recorded on the branch

- Full Windows CI run #1252: https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/53314075359
- Exact tested head: `d22e05099b9d2cdd2922b4b8336dfd33af864dcf`.
- Application tests: 526 passed.
- Web tests: 57 passed.
- The application suite includes the real Microsoft-signed embedded EXE fixture, a SignTool-generated secondary-signature rejection fixture, installed DriverStore catalog-member signer extraction fixture, and modified-member rejection check.
- Windows Authenticode matrix run #4: https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/53314075253; 9 targeted tests passed on `windows-2022` and 9 passed on `windows-2025`.
- Build, JavaScript syntax, PowerShell syntax, and PowerShell path-safety checks passed.
- Earlier custom catalog fixture attempts using `New-FileCatalog` could not load `Microsoft.PowerShell.Security` on the runner, including when explicitly invoking Windows PowerShell 5.1. Those attempts were replaced by the installed DriverStore catalog-member fixture above.

## Remaining blockers

- Add controlled catalog-signed CAB/MSU fixtures and prove exact member hash, catalog file, PKCS#7 signer, and Windows trust association before enabling catalog binding.
- Add controlled adversarial fixtures for expired, revoked, malformed, multi-signer, and secondary-signature packages.
- Extend compatibility validation across the supported Windows Server versions and package types, including MSI/MSP and catalog CAB/MSU.
- Complete independent security review on the final exact head.
- Verify the intended Windows/IIS host and production key provisioning/rotation/recovery process.

Passing CI does not establish production readiness. This PR remains draft. No merge, endpoint execution, installer execution, scheduling, or deployment execution is authorized by this workstream.
