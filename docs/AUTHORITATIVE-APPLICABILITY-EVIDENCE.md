# Authoritative package applicability evidence

## Purpose and boundary

This module extends the existing `PackageApplicabilityRules` evaluator. It does not add a second decision engine. The evaluator remains the single deterministic decision point for package SHA-256, exact Windows Update identity, Windows product, edition, architecture and numeric build range.

The Microsoft Product Lifecycle export remains lifecycle evidence only. It describes product support dates; it is not update-specific applicability metadata. Imported package catalogue rows remain untrusted descriptive observations and are never promoted into applicability evidence.

## Evidence protocol

The provider contract is vendor-extensible:

- `IPackageApplicabilityEvidenceProvider` retrieves a detached signed evidence envelope for an exact package SHA-256, exact Windows Update identity and exact endpoint product/edition/architecture/build profile.
- `SignedJsonPackageApplicabilityEvidenceProvider` is the HTTPS adapter for a configured signed JSON source.
- `PackageApplicabilityEvidenceValidator` validates the ECDSA-SHA256 signature, pinned key ID, source ID, HTTPS origin/path prefix, schema version, unique JSON properties, payload size, evidence ID, package hash, UpdateID/revision, Windows product, edition, architecture, build range, retrieval timestamp and expiry.
- `PackageApplicabilityAssessmentService` persists the signed evidence and calls the existing `PackageApplicabilityRules.Evaluate` method.
- At deployment approval, the same service reads the append-only history, checks the external HMAC, verifies the original source signature again, rechecks freshness and re-evaluates the exact package/update against the latest current endpoint scan profile.

The update identity is the Windows Update `UpdateID` GUID and its `RevisionNumber`, formatted as `GUID:revision`. A KB number or display title is not a substitute. The endpoint scan must independently report the same GUID and revision. Windows product mapping is intentionally strict: only scan OS strings beginning exactly with `Microsoft Windows 10 ` or `Microsoft Windows 11 ` are mapped to those products.

## Trust configuration

There is deliberately no built-in trusted source and no built-in signing key. The provider is **disabled by default**. Supplying a URL and key is not enough to activate it: an operator must explicitly set both `PatchBolt:Applicability:Enabled=true` and `PatchBolt:Applicability:TrustConfigurationVerified=true`, after completing independent source-owner and public-key fingerprint verification. The latter setting is an operator attestation only; it is not cryptographic proof that verification occurred. The remaining settings must also be supplied:

- `PatchBolt:Applicability:Enabled`
- `PatchBolt:Applicability:TrustConfigurationVerified`
- `PatchBolt:Applicability:EvidenceEndpoint`
- `PatchBolt:Applicability:SourceUriPrefix`
- `PatchBolt:Applicability:SourceId`
- `PatchBolt:Applicability:KeyId`
- `PatchBolt:Applicability:PublicKeySpkiBase64`
- `PatchBolt:Applicability:IntegrityKeys` — semicolon-separated `keyId=Base64Key` entries (each key exactly 256 bits)
- `PatchBolt:Applicability:IntegrityActiveKeyId` — key ID used for new evidence rows
- Legacy compatibility: `PatchBolt:Applicability:IntegrityKeyBase64` is accepted as the single `legacy` key when no key-ring settings are supplied.

The provider requests `packageSha256`, `updateIdentity`, `windowsProduct`, `edition`, `architecture` and `build` as exact query values. The source must return JSON with `KeyId`, `Payload` and `Signature`. `Payload` is base64 of the exact UTF-8 JSON document signed using ECDSA with SHA-256; `Signature` is base64 of the corresponding ECDSA signature. The signed document has schema version 1 and contains:

- `EvidenceId`, `SourceId`, `SourceReference`
- `PackageSha256`, `UpdateIdentity`
- `WindowsProduct`, `Edition`, `Architecture`
- `MinimumBuild`, `MaximumBuild`
- `RetrievedUtc`, `ExpiresUtc`

The public key must be provisioned out-of-band only after an administrator independently validates the source owner's identity and confirms the key fingerprint through an authenticated vendor channel. The HMAC key must be a separate randomly generated secret of at least 256 bits, held in protected deployment configuration/secret storage and never in SQLite, source control, the signed payload or logs.

### HMAC rotation and recovery

The applicability evidence store supports an external HMAC key ring while preserving the existing fixed-width 64-character `record_hmac` database format. During rotation, configure both the previous key and the new key in `IntegrityKeys`, set `IntegrityActiveKeyId` to the new key ID, and retain every previous key while evidence authenticated by it remains in the database. New evidence rows use the active key; reads verify each stored MAC against all configured retained keys using constant-time comparisons. Key IDs are configuration labels and are not stored in SQLite, so no destructive schema migration is needed and legacy 64-character HMAC rows remain compatible.

The key ring rejects duplicate IDs, malformed Base64, non-256-bit keys and an active key ID that is not present. If a required historical key is missing, evidence verification fails closed and applicability is blocked. Do not delete old keys merely because a new active key is configured. Recovery requires restoring the exact prior key material from protected secret backup; a lost key cannot be reconstructed from SQLite. Regression tests cover old-row verification after active-key change, new-row signing with the new active key, invalid key-ring configuration and failure when a historical key is missing.

This is key-versioned rotation by retaining old keys, not bulk re-HMAC of historical rows. A separate maintenance operation would be required to re-HMAC old records and retire an old key safely; no such operation is currently exposed. Production still requires an external secret manager, backup/recovery controls and independently reviewed operator procedures.

**No vendor/source is declared authoritative by this repository change.** The adapter provides a cryptographically pinned trust path, but the production source ID, signing key and source endpoint must be independently verified and configured before any evidence can validate. Do not use a public key copied from an unverified feed, a catalogue row, a title, or this repository.

## Persistence and conflict handling

Migration 24 creates `package_applicability_evidence`. Evidence rows are append-only (SQLite update/delete triggers), retain the signed payload and signature, and are authenticated with an HMAC key stored outside the database. Reads verify the HMAC, payload digest and consistency between signed payload and indexed columns.

The store inspects the full history for the exact package/update and endpoint product/edition/architecture profile. Different endpoint profiles have separate signed evidence records; contradictory records for the same exact profile block applicability rather than silently selecting/replacing a row. A changed applicability claim can supersede the immediately prior record only when the new source-signed document explicitly names that prior EvidenceId; the full chain remains stored and checked. Malformed, stale, future-dated, missing, tampered or mismatched evidence returns a stable blocked/not-applicable reason code.

Administrator review notes use the existing append-only deployment review repository. They can record the ambiguity, rationale and suggested next action; they cannot change evidence, clear a blocker, promote package trust or authorize deployment.

## Transport and verification coverage

The web host configures a 30-second timeout and disables automatic HTTP redirects for the evidence client. The provider rejects a response whose final request URI is outside the configured HTTPS host, port and path-segment prefix, bounds the envelope to 384 KiB, and reads the response with cancellation support. Provider request tests assert the exact package hash, UpdateID/revision and endpoint profile query values; reject off-prefix response origins and sibling paths; and cover timeout cancellation, malformed JSON and oversized envelopes. These tests exercise the provider boundary; they do not prove the behavior of an external production service or its network infrastructure.

The current test coverage includes exact package hash and update identity mismatch, product/edition/architecture/build mismatch, expiry and future timestamps, invalid key/signature/source provenance, source path-prefix boundaries, payload tampering, append-only triggers, conflicting history, explicit supersession, separate endpoint profiles, and request-time persistence followed by approval-path revalidation.

| Requirement | Current coverage / status |
|---|---|
| Exact package SHA-256 and UpdateID/revision binding | Validator tests; mismatch cases |
| Windows product, edition, architecture and build | Profile mismatch theory tests |
| Signature, provenance and freshness | Invalid signature/key/source and stale/future tests |
| Evidence tampering and append-only persistence | SQLite trigger and HMAC tampering test |
| Conflicting and superseded history | Conflict and explicit supersession tests |
| Request-time persistence and approval revalidation | Assessment service test and deployment approval path |
| Provider request binding and response origin/path boundary | Provider tests |
| Provider timeout | Deterministic HttpClient timeout/cancellation test; service maps timeout to a blocked result |
| Concurrent approval | Concurrent denied approval attempts are serialized and audited; a successful-approval race test is not currently reachable because other mandatory gates intentionally block approval |
| Endpoint profile change | Revalidation reads the latest stored scan profile; dedicated approval-time profile-change test still required |
| HMAC key rotation/recovery | Not implemented; see Trust configuration |
| Existing database migration | Migration 24, schema/readiness tests and a populated version-23-to-24 upgrade regression test |
| Microsoft source identity and production signing-key provenance | Not established; requires independent vendor verification and a Microsoft-specific source adapter |

Approval denials caused by applicability revalidation or approval-policy/state checks are written to the central audit log in the same SQLite transaction before the denial is returned. This audit event records the request resource and reason codes, not secrets or signed payloads.

## Microsoft source context

Microsoft documents that the Windows Update Server-Server synchronization protocol retrieves update metadata from Microsoft Update, including UpdateID, revision number, product/category and applicability metadata. The protocol's metadata is the appropriate class of source material for a future first-party Microsoft adapter; the Product Lifecycle workbook is not. See:

- [Microsoft Learn: MDM device update management and Server-Server sync metadata](https://learn.microsoft.com/en-us/windows/client-management/device-update-management)
- [Microsoft Learn: WSUS update applicability rules](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902473(v=vs.85))
- [Microsoft's Update Server Server Sync SDK documentation](https://microsoft.github.io/update-server-server-sync/api/index.html)

This implementation does not claim to implement Microsoft's WSUS Server-Server protocol or validate Microsoft's production signing keys. The configured signed JSON provider is an extensible evidence transport contract; a Microsoft-specific adapter and independently verified Microsoft provenance/key model remain a deployment integration task.

## Deployment safety

A missing provider, invalid key, unavailable endpoint, malformed response, stale evidence, conflict, or exact-binding mismatch blocks the request. Approval revalidates stored signed evidence and current scan profile; it does not trust the request-time decision alone. Existing endpoint identity, package signature/hash trust, pilot, servicing, capacity, power, lifecycle and active-job blockers are unchanged. Administrator review cannot override any of them.

No remote endpoint execution, installer execution, scheduling, automation or LLM-based decision-making is added.
