# Central package repository

## Scope

The package library is a central, content-addressed store. Operators can upload approved package file types (MSU, CAB, MSI, MSP and EXE) and review recent metadata. The server streams the upload to a unique staging file, computes SHA-256, compares it with the operator-supplied digest, and only then moves the content into its SHA-256-addressed location. Duplicate content is stored once.

A matching SHA-256 proves that the uploaded bytes match the supplied digest. It does **not** prove who published the file, that the file is safe, or that it is suitable for a particular endpoint. Every new artifact remains `Pending` until an Administrator performs the separate signature-verification workflow; neither upload nor a `Verified` signature status authorizes execution by itself. The operator package library also exposes an on-demand stored-content recheck: it recomputes the on-disk SHA-256 and size, reports missing or altered bytes as an integrity failure, and writes an audit event. This check proves file integrity against the recorded digest only; it does not establish publisher identity or Authenticode trust. There is no package download or deployment endpoint in this milestone.

## Upload

The authenticated Operator API is:

```http
POST /api/packages?fileName=windows-update.msu&sha256=<64-hex-character-digest>
Content-Type: application/octet-stream

<raw package bytes>
```

The browser UI exposes the same operation. Obtain the digest from a trusted source, for example on a controlled Windows admin workstation:

```powershell
Get-FileHash -LiteralPath .\windows-update.msu -Algorithm SHA256
```

The application rejects empty bodies, unsupported or path-like filenames, invalid digests, and uploads larger than 4 GiB minus 1 byte. The server computes the digest independently; a mismatch leaves no package metadata and removes the staging file. The package repository's lower-level storage limit is 8 GiB, but the HTTP upload limit is constrained by IIS request filtering.

## IIS and filesystem configuration

The published IIS site's request-filtering configuration must allow the application upload limit. In the site's `web.config`, the relevant configuration is:

```xml
<system.webServer>
  <security>
    <requestFiltering>
      <requestLimits maxAllowedContentLength="4294967295" />
    </requestFiltering>
  </security>
</system.webServer>
```

Merge this setting into the ASP.NET Core publish-generated `web.config`; do not replace the generated `aspNetCore` process configuration. Verify that the IIS configuration section is unlocked and test a small upload before enabling larger files. Reverse proxies and network security appliances may impose a lower body-size limit.

Set `PatchBolt:PackageDirectory` to a dedicated data volume where practical. Grant write access only to the PatchBolt application-pool identity and Administrators; grant read access only to identities that need backup or controlled inspection. Do not place package storage under the web root or a user-writable directory. Back up package files and SQLite metadata together, and verify hashes after restore. The repository checks the configured root, its existing ancestors, staging path, content path and verification path for Windows reparse points, and fails closed when it detects one. This is a defense-in-depth preflight, not a substitute for restrictive ACLs: an administrator must prevent untrusted principals from replacing repository directories between checks and file operations. The application does not attempt to repair or follow a detected junction.

## Interrupted uploads and orphan recovery

The repository uses a filesystem content store and SQLite metadata, so a crash can occur between moving verified bytes into the content-addressed directory and committing the metadata row. The upload staging file is removed in the normal exception/cancellation path, but process termination can leave a staging file; a metadata transaction failure after the content move can leave an unreferenced content file. These cases must be treated as recoverable storage states, not silently ignored.

The read-only report is now available to Administrators at `GET /api/packages/reconciliation`. It reports the scan time, database/content/staging counts, volume free/total capacity when available, and findings for malformed metadata digests/paths, missing content, size/hash mismatches, changing files, orphaned content, staging files and scan/access errors. The scan is bounded to 10,000 metadata rows read, 10,000 content/staging files inspected, 10,000 findings and 20 GiB of content hashing per run; it marks the report incomplete when a bound is reached. It checks paths against the configured root and rejects reparse points; findings contain safe relative paths and artifact IDs where applicable. The endpoint writes a summary audit event. It never deletes, moves, overwrites or adopts files.

Staging files older than 24 hours are labelled `StagingOlderThan24Hours`; recent staging files are reported separately. Reconciliation remains read-only. The cleanup workflow additionally requires the 24-hour retention gate, an unexpired operation-lease check, exact-path/reparse-point validation and a fresh metadata-reference check inside a write transaction immediately before deletion. The report alone never authorizes cleanup.

A separate cleanup operation may be considered only after the read-only report is proven reliable. It must require Administrator authorization, a fresh second check, a conservative age threshold, no active upload/verification lease, a database-reference recheck immediately before deletion, exact-path ownership checks and an audit record. Unknown files, ambiguous states, access errors and recent files must be retained. Do not automatically adopt orphaned bytes as trusted package metadata. Re-upload and re-verify through the normal path instead.

Capacity controls must also account for both staging and final content, concurrent uploads, deduplicated bytes, backup space and temporary restore copies. A full disk must fail safely without changing existing package metadata or deleting unrelated files.

## Administrator publisher allowlist management

Schema migration 18 adds a persistent publisher allowlist with an active-thumbprint uniqueness constraint. Administrators can add, edit and revoke SHA-1 or SHA-256 certificate thumbprints and select exact package extensions (.EXE, .MSI, .MSP, .CAB and .MSU). Thumbprints are normalized; malformed values, unsupported extensions, duplicate extensions and duplicate active certificates are rejected. A revoked certificate can be re-added as a new entry if required.

The management API is administrator-only and all state-changing requests are protected by the application's antiforgery middleware. Add, update and revoke operations write their audit event in the same SQLite transaction as the allowlist change, and require a non-empty authenticated actor identity. The administrator console exposes the same operations and displays active and revoked entries.

**Important trust boundary:** this module stores administrative policy and is consumed by the manual Windows signature-verification service. A package is marked `Verified` only when the verifier reports operating-system trust and unchanged bytes, and the extracted signer matches an active allowlist entry for that exact package extension. An allowlist entry alone is never proof that a package's signer has been correctly identified. The separate authoritative signer-to-exact-artifact binding evidence is still incomplete, so deployment remains blocked.

## Publisher policy decision rules

The application layer now has a pure, fail-closed publisher policy decision component. It requires a successful operating-system Authenticode trust result, an exact certificate thumbprint (40- or 64-hex form), an explicitly configured non-empty allowlist entry, and an exact allowed package extension. Wildcards, malformed entries, unsupported extensions and an empty allowlist reject the package. A malformed allowlist entry invalidates the policy rather than being silently ignored.

This component does not perform Authenticode verification or extract the signer. The Windows verification service applies the policy to signer identities returned by the Windows verifier. Exact signer extraction and trust-session binding remain format-specific, and authoritative persisted signer-to-artifact binding is not yet complete; deployment must remain blocked.

## Format-specific verification boundary

A single generic embedded-signature check is not sufficient for the full accepted file set. The verifier must select a format-aware trust path and reject formats for which the selected Windows trust API cannot establish the expected publisher identity:

- **EXE, MSI and MSP:** verify the embedded Authenticode signature with the Windows trust provider; capture the verified signer certificate from the same signed artifact; enforce chain, revocation and timestamp policy. MSI/MSP must be tested separately because installer signature handling and transforms can differ from a generic PE executable.
- **CAB and MSU:** do not assume an embedded-signature API result is equivalent to Windows Update catalog trust. Verify the relevant catalog/package relationship using Windows catalog trust APIs and establish that the catalog covers the exact package bytes. A detached catalog must not be accepted merely because it is signed by an allowed publisher.
- **All formats:** hash the exact stored bytes before and after verification, bind the result to the content-addressed artifact ID and file size, record the verifier/API outcome, signer thumbprint, chain/revocation status and verification time, and leave the artifact Pending on any error or unsupported platform.
- **Execution boundary:** the verifier is a read-only service on the PatchBolt host. It must not launch the package, install it, alter endpoint state, or add EDR exclusions. Deployment must independently re-check stored bytes and trust status immediately before execution.

The current publisher policy rules are only the final decision layer. They must never receive a caller-supplied boolean as proof of signature validity from an API request; the trust result must come from the server-side verifier over the stored artifact.

## Required next trust gates

Before any package can be selected for deployment:

1. Complete the Windows Authenticode path by binding the signer certificate to the exact signature accepted by the platform trust provider; retain the current fail-closed behavior until this is proven.
2. Enforce an explicit, administrator-controlled publisher allowlist with exact certificate thumbprints and documented subject matching policy.
3. Record signer identity, thumbprint, timestamp, trust-chain/revocation result, verification time and rejection reason.
4. Re-verify the on-disk file hash before signature assessment and before any future deployment.
5. Keep unknown, expired, untrusted, revoked, tampered, unsigned and policy-mismatched packages rejected by default.
6. Review MSI/MSP and EXE publisher policies with the desktop project's existing installer safety controls before enabling deployment.
7. Add signature-policy tests and Windows integration tests using controlled test certificates.

Never add broad EDR exclusions. Package storage and signature verification must not silently alter endpoint services, firewall rules, GPOs or security controls.

## Verification implementation research (2026-12-31)

The Windows API implementation must preserve the format distinction above. Microsoft documents `WinVerifyTrust` with `WINTRUST_ACTION_GENERIC_VERIFY_V2` for Authenticode object verification, and `WINTRUST_DATA` exposes separate file and catalog choices plus whole-chain revocation settings. The API returns zero only when the selected trust provider accepts the object; the caller must also close verification state when using stateful verification. This is the intended native boundary for the embedded EXE/MSI/MSP path. Microsoft documents `WTHelperProvDataFromStateData` and `WTHelperGetProvSignerFromChain` as ways to inspect that provider state, but explicitly warns that these helper functions may be altered or unavailable in later Windows versions and recommends caution. They have no associated import library and must be dynamically resolved. They are therefore not accepted as a production signer-binding solution merely because they are callable on a test host; any use would need explicit OS compatibility coverage, exact signature-index binding, controlled fixtures and fail-closed behavior. If that cannot be maintained reliably, choose a supported alternative rather than silently falling back to unbound certificate extraction.

PowerShell's `Get-AuthenticodeSignature` is not a substitute for the format-specific implementation: Microsoft documents that when a file has both embedded and Windows catalog signatures, the cmdlet returns the catalog signature. That behavior is useful diagnostically but does not by itself prove which trust path was used for the package. CAB/MSU catalog verification therefore remains a separate implementation and test gate.

References:
- [Microsoft WinVerifyTrust](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust)
- [Microsoft WINTRUST_DATA](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data)
- [Microsoft WINTRUST_SIGNATURE_SETTINGS](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_signature_settings)
- [Microsoft Get-AuthenticodeSignature](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature)

No verifier has been enabled by this research note; all uploaded packages remain Pending.

## Initial Windows embedded-signature verifier (not deployment approval)

The web host now registers an `IPackageSignatureVerifier` implementation for a first, deliberately narrow verification slice:

- EXE/MSI/MSP are sent to the Windows Authenticode trust provider through native `WinVerifyTrust`, with UI disabled and whole-chain revocation checking requested.
- The service opens the artifact read-only without write/delete sharing, checks the recorded size and SHA-256 before trust evaluation, checks the bytes again before returning evidence, and requires the WinTrust verification state to close successfully.
- The current implementation attempts to read the signer certificate from the live WinTrust provider state using `WTHelperProvDataFromStateData`, `WTHelperGetProvSignerFromChain` and `WTHelperGetProvCertFromChain`. It returns the extracted subject and thumbprints when that read succeeds; otherwise signer identity is null. This is **not yet an accepted production signer-binding mechanism**: Microsoft warns these helper APIs may change or be unavailable, and the current code uses static P/Invoke declarations rather than the documented dynamic-resolution approach. Native structure size assertions do not prove the returned certificate is the signer of the exact signature accepted by Windows.
- CAB/MSU use a separate catalog trust path. The verifier calculates the catalog hash from the open package handle, enumerates matching catalogs, and asks WinVerifyTrust to validate the package as a member of each candidate catalog. It attempts to read the signer from that same catalog trust session. A successful catalog trust result without readable signer identity cannot satisfy publisher policy.
- Non-Windows hosts, invalid metadata, missing files, trust failures, and verification errors fail closed.

This is an initial verifier boundary, not a completed publisher approval workflow. It is not yet wired to a user-facing verification endpoint or persisted trust evidence; it does not apply the configured publisher allowlist; it enumerates and verifies each embedded signature individually with a 32-signature bound. Regression tests assert native structure sizes and pointer offsets for both x86 and x64 layouts. The standard suite does not invoke the native trust provider. These tests do not replace controlled signed EXE/MSI/MSP and dual-signature fixtures. Signer identity is intentionally withheld until controlled Windows integration work can bind the reported certificate to the exact signature accepted by the trust provider, including dual-signed samples and MSI/MSP samples. This verifier cannot change package state. No package state is changed by this service and every uploaded package remains Pending / not approved for deployment.

The verifier checks `WINTRUST_SIGNATURE_SETTINGS.dwVerifiedSigIndex` after each successful native call and requires it to equal the requested `dwIndex` for the primary and every secondary signature. A mismatch is rejected before the trust result can be returned. This confirms the index Windows says it verified; it does not independently establish that the certificate extracted through the provider-state helper APIs belongs to that exact signature. The regression suite asserts the field's native ABI offset, but only controlled Windows fixtures can exercise the live provider behavior and validate the signer association.

The current CI verifies compilation, fail-closed behavior, and native structure ABI layout assertions. It does not invoke the native trust provider in the standard test suite: a prior native integration test was removed from CI because trust-provider revocation checks could stall the runner. It does not prove a known-good trusted signature, a known-bad signature, revocation response, timestamp behavior, catalog membership, exact signer extraction, or operational behavior on the target IIS host. Controlled Windows integration testing is still required outside the standard CI path.

Microsoft API references:
- [WinVerifyTrust](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust)
- [WINTRUST_DATA](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data)
- [Microsoft embedded PE signature example](https://learn.microsoft.com/en-us/windows/win32/seccrypto/example-c-program--verifying-the-signature-of-a-pe-file)


Additional signer-provider API references:
- [Microsoft WTHelperProvDataFromStateData](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-wthelperprovdatafromstatedata)
- [Microsoft WTHelperGetProvSignerFromChain](https://learn.microsoft.com/en-us/windows/desktop/api/Wintrust/nf-wintrust-wthelpergetprovsignerfromchain)
- [Microsoft CryptCATAdminEnumCatalogFromHash](https://learn.microsoft.com/en-us/windows/desktop/api/mscat/nf-mscat-cryptcatadminenumcatalogfromhash)


## Initial Windows catalog trust path (not publisher approval)

The Windows verifier now has a separate CAB/MSU catalog path. It opens the stored artifact read-only, calculates a SHA-256 catalog hash from that same open handle, enumerates catalogs containing that hash, and supplies the uppercase hexadecimal hash as the member tag to `WinVerifyTrust` through `WINTRUST_CATALOG_INFO` and `WTD_CHOICE_CATALOG`. The trust call receives the catalog path, exact package path and open file handle, calculated hash, and the catalog administrator context. It requests whole-chain revocation checking, disables UI, and closes each trust-provider state. Catalog candidates are bounded to 64; catalog and administrator contexts are released, and cleanup failure rejects verification. The independently recorded SHA-256 and size are checked before and after the native trust operation.

This establishes operating-system catalog trust for a catalog member matching the package hash; it does **not** establish an allowed publisher. The verifier attempts to extract the signer from the same catalog trust-provider state and may return subject and thumbprints when extraction succeeds. That extraction still depends on the undocumented/unstable provider-state helper APIs described above and has not been validated against controlled catalog fixtures. A missing or unproven signer association must be rejected by publisher policy. The verifier is not wired to an approval or deployment workflow; packages remain Pending. CAB/MSU trust must not be interpreted as approval.

The standard suite currently checks the native structure ABI sizes and fail-closed metadata handling, but it does not contain controlled trusted/untrusted CAB/MSU fixtures. Before relying on this path operationally, add Windows integration fixtures for a trusted member, absent member, mismatched member tag, multiple matching catalogs, untrusted/revoked signer, and file mutation. Also confirm behavior on the target IIS host. The `WTD_CHOICE_SIGNER` / `WINTRUST_SGNR_INFO` route is not a substitute for exact signer binding: Microsoft describes it as verifying a `CMSG_SIGNER_INFO` structure, not proving that signer info corresponds to the exact file signature accepted by the file trust provider.


References:
- [CryptCATAdminAcquireContext2](https://learn.microsoft.com/en-us/windows/win32/api/mscat/nf-mscat-cryptcatadminacquirecontext2)
- [CryptCATAdminCalcHashFromFileHandle2](https://learn.microsoft.com/en-us/windows/win32/api/mscat/nf-mscat-cryptcatadmincalchashfromfilehandle2)
- [CryptCATAdminEnumCatalogFromHash](https://learn.microsoft.com/en-us/windows/desktop/api/mscat/nf-mscat-cryptcatadminenumcatalogfromhash)
- [WINTRUST_CATALOG_INFO](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_catalog_info)
- [WINTRUST_DATA catalog choice](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data)
- [Microsoft Windows classic code-signing sample](https://github.com/microsoft/Windows-classic-samples/blob/main/Samples/Security/CodeSigning/cpp/codesigning.cpp)

## Database promotion and immutability guards

Schema migration 10 adds explicit evidence flags for operating-system trust, unchanged artifact bytes, and publisher-policy acceptance. SQLite insert/update triggers reject any transition to `Verified` unless all three flags are true, a verification timestamp is present, and a syntactically valid 40- or 64-character hexadecimal signer thumbprint is recorded. Existing artifacts migrate with all evidence flags false and remain `Pending`. This is a fail-closed consistency guard, not a trust oracle: only a future server-side verification workflow may populate these fields, and it must bind the signer to the exact signature accepted by Windows before applying publisher policy. The current verifier still withholds signer identity, so no package can legitimately pass this guard yet.

Schema migration 11 makes a row immutable once its status is `Verified`: SQLite rejects every subsequent update and deletion of that artifact. This protects the recorded file identity, content digest, storage path, size, signer evidence and verification status from ordinary application-level mutation. A future signer revocation or artifact retirement workflow will require an explicit, audited design rather than silently editing a verified row. These triggers are database consistency controls, not tamper-proof storage; a privileged administrator able to alter the SQLite schema or database files remains outside this protection boundary.


## Signer-binding research follow-up (2026-12-31)

A potentially supportable alternative to the WinTrust provider-state helper APIs is now identified for a controlled prototype:

- Windows documents `CryptSIPGetSignedDataMsg` as retrieving an Authenticode signature from a file. Its `dwIndex` parameter is explicitly reserved and must be zero, so it is not a general secondary-signature extractor.
- Windows documents the CryptoAPI signed-message flow: decode the returned PKCS#7/CMS message with `CryptMsgOpenToDecode` / `CryptMsgUpdate`, then use `CryptMsgGetAndVerifySigner` to obtain the certificate whose key verifies a signer in that message. This proves the message-level signer association; it does not itself establish Authenticode chain/revocation trust.
- A narrow candidate is therefore to support only a single embedded signature initially: reject any artifact for which WinTrust reports secondary signatures; retrieve the primary SIP signature (index zero); resolve and cryptographically verify its CMS signer; then require the existing `WinVerifyTrust` primary-signature check to succeed over the same unchanged file handle and hash. The signer thumbprint must come from that exact decoded SIP message, never from an unrelated certificate search or a convenience API that may select a different signature.
- CAB/MSU require a separate catalog-specific prototype. The verifier must retain the exact catalog path whose member trust check succeeded, extract the signer from that catalog's signed message, and prove the extracted message is the same catalog signature accepted by the catalog trust call. Multiple signatures or ambiguous signer associations must reject. Do not reuse the embedded-file shortcut.

This is a research direction, **not an implemented or accepted trust mechanism**. Microsoft documents the component APIs, but does not state that this combined procedure alone establishes the required end-to-end binding for every supported package format. Before code can return signer identity, a Windows-only prototype must demonstrate exact primary-signature correspondence with controlled single-signed and dual-signed EXE/MSI/MSP fixtures, plus catalog fixtures for CAB/MSU. It must also test malformed CMS, multiple signers, missing signer certificates, file mutation, revocation and cleanup failures. Until those tests run on a real Windows host, signer identity remains null and every uploaded package remains Pending.

References:
- [CryptSIPGetSignedDataMsg](https://learn.microsoft.com/en-us/windows/win32/api/mssip/nf-mssip-cryptsipgetsigneddatamsg)
- [CryptMsgGetAndVerifySigner](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptmsggetandverifysigner)
- [CryptMsgGetParam](https://learn.microsoft.com/en-us/windows/win32/api/wincrypt/nf-wincrypt-cryptmsggetparam)
- [Decoding Signed Data](https://learn.microsoft.com/en-us/windows/win32/SecCrypto/decoding-signed-data)
- [WinVerifyTrust](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust)


## Repository lifecycle protection

Schema migration 19 adds cross-instance package repository operation leases and persisted cleanup previews. Uploads register a lease before creating a staging file and renew it during long transfers; stored-package integrity checks also register leases. Completed operations close their leases. Expired active leases are marked Abandoned during cleanup preview generation, and abandoned/expired leases do not authorize retention indefinitely.

Administrator-only cleanup is a two-step manual operation:

1. Request a preview. A complete, bounded reconciliation is required. Only content-addressed files with no metadata reference and staging files older than 24 hours are candidates. Files younger than 24 hours are retained. A preview expires after 15 minutes and is bound to the administrator who requested it.
2. Explicitly confirm the preview. The service revalidates every candidate's exact repository-relative layout, rejects path traversal and reparse points, starts an immediate SQLite write transaction, and performs a fresh metadata-reference and unexpired-operation-lease check immediately before deleting each file. The write transaction serializes cleanup against new operation-lease acquisition across host instances.

Cleanup deletes individual validated files only; it never recursively deletes directories and never follows junctions or reparse points. Unknown paths, incomplete reconciliation, excessive candidate counts, active leases, referenced content, expired previews and ambiguous conditions are preserved. Cleanup preview, each successful file deletion, completion and API-reported failures are audited. The operation is resumable by creating a new preview after an interrupted request; already-absent files are reported separately.

The lease expiry is 30 minutes and upload heartbeats occur during data transfer. The 24-hour minimum file-age gate is an additional conservative retention boundary, not a substitute for leases. These controls assume the configured repository root and its parent directories remain writable only by trusted administrators and the PatchBolt service identity. They do not make a compromised local administrator or a malicious filesystem administrator safe.
