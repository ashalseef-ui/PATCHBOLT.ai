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

There is deliberately no built-in trusted source and no built-in signing key. The provider is enabled only when all of these settings are supplied:

- `PatchBolt:Applicability:EvidenceEndpoint`
- `PatchBolt:Applicability:SourceUriPrefix`
- `PatchBolt:Applicability:SourceId`
- `PatchBolt:Applicability:KeyId`
- `PatchBolt:Applicability:PublicKeySpkiBase64`
- `PatchBolt:Applicability:IntegrityKeyBase64`

The provider requests `packageSha256`, `updateIdentity`, `windowsProduct`, `edition`, `architecture` and `build` as exact query values. The source must return JSON with `KeyId`, `Payload` and `Signature`. `Payload` is base64 of the exact UTF-8 JSON document signed using ECDSA with SHA-256; `Signature` is base64 of the corresponding ECDSA signature. The signed document has schema version 1 and contains:

- `EvidenceId`, `SourceId`, `SourceReference`
- `PackageSha256`, `UpdateIdentity`
- `WindowsProduct`, `Edition`, `Architecture`
- `MinimumBuild`, `MaximumBuild`
- `RetrievedUtc`, `ExpiresUtc`

The public key must be provisioned out-of-band only after an administrator independently validates the source owner's identity and confirms the key fingerprint through an authenticated vendor channel. The HMAC key must be a separate randomly generated secret of at least 256 bits, held in protected deployment configuration/secret storage and never in SQLite, source control, the signed payload or logs. Rotate it only with an explicit controlled migration/rehash plan; losing it causes persisted evidence verification to fail closed.

**No vendor/source is declared authoritative by this repository change.** The adapter provides a cryptographically pinned trust path, but the production source ID, signing key and source endpoint must be independently verified and configured before any evidence can validate. Do not use a public key copied from an unverified feed, a catalogue row, a title, or this repository.

## Persistence and conflict handling

Migration 24 creates `package_applicability_evidence`. Evidence rows are append-only (SQLite update/delete triggers), retain the signed payload and signature, and are authenticated with an HMAC key stored outside the database. Reads verify the HMAC, payload digest and consistency between signed payload and indexed columns.

The store inspects the full history for the exact package/update and endpoint product/edition/architecture profile. Different endpoint profiles have separate signed evidence records; contradictory records for the same exact profile block applicability rather than silently selecting/replacing a row. A changed applicability claim can supersede the immediately prior record only when the new source-signed document explicitly names that prior EvidenceId; the full chain remains stored and checked. Malformed, stale, future-dated, missing, tampered or mismatched evidence returns a stable blocked/not-applicable reason code.

Administrator review notes use the existing append-only deployment review repository. They can record the ambiguity, rationale and suggested next action; they cannot change evidence, clear a blocker, promote package trust or authorize deployment.

## Microsoft source context

Microsoft documents that the Windows Update Server-Server synchronization protocol retrieves update metadata from Microsoft Update, including UpdateID, revision number, product/category and applicability metadata. The protocol's metadata is the appropriate class of source material for a future first-party Microsoft adapter; the Product Lifecycle workbook is not. See:

- [Microsoft Learn: MDM device update management and Server-Server sync metadata](https://learn.microsoft.com/en-us/windows/client-management/device-update-management)
- [Microsoft Learn: WSUS update applicability rules](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902473(v=vs.85))
- [Microsoft's Update Server Server Sync SDK documentation](https://microsoft.github.io/update-server-server-sync/api/index.html)

This implementation does not claim to implement Microsoft's WSUS Server-Server protocol or validate Microsoft's production signing keys. The configured signed JSON provider is an extensible evidence transport contract; a Microsoft-specific adapter and independently verified Microsoft provenance/key model remain a deployment integration task.

## Deployment safety

A missing provider, invalid key, unavailable endpoint, malformed response, stale evidence, conflict, or exact-binding mismatch blocks the request. Approval revalidates stored signed evidence and current scan profile; it does not trust the request-time decision alone. Existing endpoint identity, package signature/hash trust, pilot, servicing, capacity, power, lifecycle and active-job blockers are unchanged. Administrator review cannot override any of them.

No remote endpoint execution, installer execution, scheduling, automation or LLM-based decision-making is added.
