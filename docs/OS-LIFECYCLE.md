# Windows OS lifecycle assessment rules

The lifecycle rules are a pure application-layer assessment. They do not install updates, change edition, infer ESU enrollment, or mark an endpoint compliant. The caller must supply an OS product/edition string, numeric build and an explicit assessment date. Unknown builds return Unknown; LTSC/LTSB variants not explicitly covered return SpecialLifecycleReview rather than a false Supported result.

Current rules cover Windows 10/11 client builds and Windows Server 2003/2008/2012/2016/2019/2022/2025 families. Explicit Windows 10 special-lifecycle mappings cover Enterprise LTSC 2021, IoT Enterprise LTSC 2021, Enterprise LTSC 2019 and Enterprise 2016 LTSB, with exact product/build matching. Windows 10 2016 LTSB is reported as ExtendedSecurityUpdatesUnverified during its ESU period because PatchBolt does not currently prove ESU entitlement or enrollment. Windows 10 22H2 after its base end date is also reported as ExtendedSecurityUpdatesUnverified because PatchBolt does not currently prove ESU entitlement or enrollment. Windows Server 2012/R2 is reported as ExtendedSecurityUpdatesUnverified from its 2023-10-10 Extended Support end through 2026-10-13 unless PatchBolt can verify ESU entitlement and enrollment; after that date it is EndOfSupport. Windows Server 2016 is assessed against its 2027-01-12 Extended Support end date, then reported as ExtendedSecurityUpdatesUnverified through 2030-01-08 unless PatchBolt can verify ESU entitlement and enrollment; after that date it is EndOfSupport.

Windows 11 release dates are edition-specific. The 21H2 build 22000, 24H2 Pro and Enterprise/Education do not share the same end date; the same applies to later releases. Build 22000 is handled explicitly rather than grouping unknown lower builds into its lifecycle. The rules include 25H2, 26H1 and 26H2 build families. LTSC has separate product lifecycles and is not generalized from standard feature-release dates.

Lifecycle matching must use current information obtained online from authoritative Microsoft lifecycle sources. Do not treat a permanently hardcoded date table as the source of truth. PatchBolt should maintain a centrally refreshed lifecycle reference dataset: retrieve and validate Microsoft source data online, record the source URL and retrieval/validation timestamp, then match endpoint-reported product, edition, version and build against that dataset. Reuse the centrally refreshed dataset across endpoint scans rather than making a separate external request for every endpoint. If the source is unavailable or a product/edition cannot be matched confidently, retain the last known-good dataset with its age clearly visible, or return Unknown/SpecialLifecycleReview; never silently guess or label stale data as live. A source refresh must not overwrite the last known-good dataset with incomplete or malformed data. Existing assessments should be eligible for reassessment when the reference dataset changes. The following official Microsoft sources are initial references for source discovery and validation:

- Windows client supported versions: https://learn.microsoft.com/windows/release-health/supported-versions-windows-client
- Windows 11 release information: https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information
- Windows 11 Enterprise and Education lifecycle: https://learn.microsoft.com/en-us/lifecycle/products/windows-11-enterprise-and-education
- Windows Server release information: https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info
- Windows Server 2012 ESU end: https://learn.microsoft.com/en-us/windows/release-health/status-windows-server-2012
- Extended Security Updates dates: https://learn.microsoft.com/en-us/lifecycle/faq/extended-security-updates

## Microsoft lifecycle source assessment (2027-01-01)

Use Microsoft's published Product Lifecycle Export as the primary machine-ingestion source for product, edition, release and support dates. Microsoft documents a row per product/edition/release combination and fields for support policy, start date, mainstream/extended end dates, retirement date, release start/end dates and documentation URL:
https://learn.microsoft.com/en-us/lifecycle/products/export/
https://learn.microsoft.com/en-us/lifecycle/products/export/guidance

The export is an XLSX download, not a documented REST API. Microsoft does not publish a freshness SLA or change notification contract for this export in the reviewed documentation. Treat each successful download as a dated source snapshot, validate its structure and required fields before activation, and retain the last known-good snapshot if retrieval or validation fails. Do not assume the export contains OS build numbers: it describes product/edition/release lifecycle rows. Build-to-release matching must be separately grounded in Microsoft's published Windows release information.

Do not assume that the export is a complete inventory of every lifecycle product or release merely because it is labelled "Export all products". A May 2026 Microsoft Q&A thread reported a substantial reduction in exported rows; the reply is not a formal Microsoft product commitment, so treat it as a coverage warning rather than confirmed specification. Before activating a downloaded snapshot, verify that it contains the required Windows client and Windows Server product/edition rows used by PatchBolt. If expected coverage is missing, reject the refresh and keep the previous known-good snapshot. Microsoft’s documented column schema is the parser contract; workbook layout and coverage must still be validated against the actual downloaded file.

Microsoft Graph's Windows Updates product/edition/servicing-period resources expose useful Windows-specific lifecycle fields, including product friendly names, edition names and servicing end dates. However, Microsoft explicitly marks these endpoints as beta and says beta APIs are not supported for production applications. Do not make PatchBolt's production lifecycle assessment depend on that beta API. It may be used for non-production research or comparison only, with the limitation visible.

Do not scrape undocumented internal website endpoints or rely on third-party lifecycle APIs as the authority. If Microsoft's published export cannot confidently cover a product or edition, retain the last verified assessment or return Unknown/SpecialLifecycleReview and expose the source limitation. A refresh must be centrally performed and reused across endpoint scans; it must not create one Microsoft request per endpoint.

A lifecycle assessment is advisory metadata. Unknown or special lifecycle cases must never be presented as confirmed supported.

## Agreed scan-to-inventory workflow

The authoritative endpoint lifecycle record must be produced by a successful endpoint scan, not inferred from Active Directory discovery:

1. The scan collects endpoint-reported OS product name, edition, version and build, together with the endpoint identity that was independently verified for that scan.
2. PatchBolt assesses those facts against the reviewed lifecycle rules using an explicit UTC assessment timestamp.
3. The scan result and lifecycle assessment are persisted together in the central database, associated with the endpoint identity and scan/job. Preserve the source and collection/assessment timestamps so the UI can distinguish scan evidence from directory metadata.
4. Inventory, dashboard, filters, reports and exports read the persisted latest successful scan result. They must not silently present AD-discovered OS values as scan-verified facts.
5. A later successful scan refreshes the stored endpoint facts and assessment. A failed, incomplete or cancelled scan must not overwrite the last successful result with partial or empty data; show its outcome separately.
6. When PatchBolt's reviewed lifecycle rules change, existing stored OS facts can be reassessed centrally without contacting every endpoint again. Record the new assessment timestamp/ruleset revision and retain enough provenance to explain the result.

Keep endpoint facts separate from the lifecycle interpretation. A lifecycle-rule update may change the assessment without changing what the endpoint reported. A new scan may change the endpoint facts and therefore the assessment. ESU entitlement/enrollment remains unverified unless separately established by a trustworthy source.


## Live Microsoft lifecycle sync (initial implementation)

PatchBolt now provides an administrator-only manual sync against the official Microsoft Lifecycle Export page. It discovers the current "Export All Products" download link from Microsoft's published page rather than hardcoding the workbook download URL or depending on undocumented internal endpoints. The download is restricted to HTTPS on `download.microsoft.com`, with bounded page/workbook sizes and a request timeout.

The XLSX reader validates the documented product/edition/release columns, supported lifecycle policy values, date cells, and minimum Windows 10, Windows 11 and Windows Server coverage. It also rejects an export that lacks the Windows 10 22H2 baseline, Windows 11 25H2-or-later release coverage, or Windows Server 2025; this prevents the previously inspected workbook ending at Windows 11 24H2 from being activated as current. It preserves the source rows and Azure Feature values rather than assuming product/edition/release is globally unique. The display-only `End of Support` text is not imported as a date.

A successful refresh is stored as an immutable snapshot with source URL, retrieval time, SHA-256, total row count and Windows row count. The active snapshot pointer and successful sync result are committed in one SQLite transaction. A failed or cancelled download, parse or validation leaves the previous active snapshot untouched. Sync attempts and outcomes are recorded, and the administrator console exposes last-sync status and the active snapshot fingerprint.

The sync is manual only; no scheduler or background polling is enabled. If the online refresh fails, an administrator can obtain Microsoft's current XLSX export through the official export page and upload it through the administrator console. The upload uses the same workbook parser and Windows coverage validation, 25 MiB size limit, SHA-256 fingerprinting, audit trail and atomic snapshot activation as the online path. A malformed, incomplete or cancelled upload leaves the previous active snapshot untouched. This is an explicit recovery path, not permission to treat an old workbook as live: administrators must retrieve a fresh export from Microsoft before uploading it. The upload source and filename are recorded in snapshot provenance. When an online refresh fails during manual scan request admission, PatchBolt accepts this fallback only if the active snapshot came from an administrator upload completed within the previous 24 hours; otherwise the request is blocked and the administrator must upload a fresh export. This freshness check does not enable endpoint execution. Microsoft does not document a complete lifecycle-data REST API, webhook or freshness SLA for this export. Microsoft describes the export columns and row structure in its guidance:
https://learn.microsoft.com/en-us/lifecycle/products/export/guidance

**Important implementation boundary:** the newly synchronized catalogue is persisted and visible to administrators, but the current inventory lifecycle assessment still uses the provisional application rules and AD-reported OS values. The catalogue is not yet wired into endpoint-fact matching or persisted scan-based assessments. Do not describe the inventory lifecycle result as live-source-backed until that follow-on integration is implemented and tested. The existing manual scan workflow still queues jobs only; it does not contact endpoints.

## Current implementation boundary

The current inventory lifecycle display is a provisional assessment based on AD-reported OS product/version fields. It is explicitly labelled AD-reported and is not evidence of a completed endpoint scan. The manual scan API currently records queued requests only; no endpoint is contacted and no scan result is produced or persisted yet.

Do not add disconnected scan-result columns or claim scan-based lifecycle reporting until the scan execution/result pipeline is implemented. At that point, use the existing scan result and inventory persistence boundaries, add only the fields required for endpoint facts, lifecycle assessment, provenance and refresh, and cover successful versus failed/incomplete scan behavior with tests. This assessment is not a compliance result, patch scan result, or proof of ESU entitlement. Do not use it alone to authorize deployment.

## Inventory presentation

Inventory API responses currently include an advisory lifecycle assessment, and the inventory table and CSV export display its status, support-end date (when known), explanation, and evidence note. The current assessment uses the OS product string and numeric build recorded during AD discovery. Windows client build extraction accepts the AD version forms `10.0 (26100)` and a plain five-digit build; unrecognized values remain Unknown. Server rules currently classify by recorded server product family.

The evidence note explicitly states that the result is based on AD-reported data and is not live endpoint verification. This field is not a compliance result, patch scan result, or proof of ESU entitlement. Do not use it alone to authorize deployment.


## Uploaded Microsoft export sample inspection (2027-01-01)

The user-provided `product-lifecycle-data-new.xlsx` was inspected to validate the real workbook layout. It contains one worksheet named `Export`, 2,942 non-empty data rows and the 13 documented columns. The workbook metadata reports a modified timestamp of 2026-07-10; treat this as workbook metadata, not a guaranteed Microsoft publication timestamp. It is approximately 175 days old as of this review date and must not be labelled live/current solely because it was recently downloaded by an operator.

The sample contains Windows 10 client releases through 22H2, Windows 11 client releases only through 24H2, and Windows Server product rows including 2012, 2012 R2, 2016, 2019, 2022 and 2025. It does not contain Windows 11 25H2 or later client release rows, so it is not sufficient to activate as the complete current Windows client reference dataset. Retain this as a parser/schema validation sample only; do not seed or activate it as the last-known-good production snapshot.

The export's `End of Support` column contains display values such as relative month counts and `Out of Support`; it is not a stable date field. Persist the explicit date columns and policy/release context instead. In particular, distinguish original-release rows from separate Extended Security Update Year rows. An ESU release row or program date does not prove a particular endpoint is enrolled or entitled.

Some non-Windows/Azure rows legitimately omit edition, release or lifecycle dates, and some product/edition/release triples are repeated for Azure feature variants. Validation must therefore be scoped to the Windows product families and supported editions required by PatchBolt; do not impose a simplistic global non-null rule or a uniqueness key that ignores Azure Feature. The workbook has no OS build-number field; build-to-release mapping remains a separate source and validation concern.


## Active catalogue assessment integration

The active validated Microsoft catalogue is now used for standard Windows 10/11 client inventory assessments when an exact product, edition and build-derived release row is available. Fixed-policy records use the published extended end date, falling back to mainstream end date; modern-policy records use release end date, falling back to retirement date. Windows 10 22H2 after its base support end remains ExtendedSecurityUpdatesUnverified because catalogue dates do not prove ESU enrollment or entitlement.

Missing or duplicate catalogue matches are reported as SpecialLifecycleReview; missing lifecycle dates are Unknown. The first integration deliberately leaves Windows Server and LTSC/LTSB on their existing explicit rules until their product/edition/release mappings can be matched without guessing. The catalogue is shared centrally; no per-endpoint Microsoft requests are made. AD-reported endpoint facts remain unverified until a successful live endpoint scan.
