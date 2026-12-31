# Windows OS lifecycle assessment rules

The lifecycle rules are a pure application-layer assessment. They do not install updates, change edition, infer ESU enrollment, or mark an endpoint compliant. The caller must supply an OS product/edition string, numeric build and an explicit assessment date. Unknown builds return Unknown; LTSC/LTSB variants not explicitly covered return SpecialLifecycleReview rather than a false Supported result.

Current rules cover Windows 10/11 client builds and Windows Server 2003/2008/2012/2016/2019/2022/2025 families. Windows 10 22H2 after its base end date is reported as ExtendedSecurityUpdatesUnverified because PatchBolt does not currently prove ESU entitlement or enrollment. Windows Server 2012/R2 is reported as ExtendedSecurityUpdatesUnverified from its 2023-10-10 Extended Support end through 2026-10-13 unless PatchBolt can verify ESU entitlement and enrollment; after that date it is EndOfSupport. Windows Server 2016 is assessed against its 2027-01-12 Extended Support end date, then reported as ExtendedSecurityUpdatesUnverified through 2030-01-08 unless PatchBolt can verify ESU entitlement and enrollment; after that date it is EndOfSupport.

Windows 11 release dates are edition-specific. The 21H2 build 22000, 24H2 Pro and Enterprise/Education do not share the same end date; the same applies to later releases. Build 22000 is handled explicitly rather than grouping unknown lower builds into its lifecycle. The rules include 25H2, 26H1 and 26H2 build families. LTSC has separate product lifecycles and is not generalized from standard feature-release dates.

These dates are maintained as a reviewed ruleset, not an automatic Microsoft feed. Revalidate them against Microsoft before each PatchBolt release and keep a visible source/review date. The current rules were checked on 2027-01-01 against:

- Windows client supported versions: https://learn.microsoft.com/windows/release-health/supported-versions-windows-client
- Windows 11 release information: https://learn.microsoft.com/en-us/windows/release-health/windows11-release-information
- Windows 11 Enterprise and Education lifecycle: https://learn.microsoft.com/en-us/lifecycle/products/windows-11-enterprise-and-education
- Windows Server release information: https://learn.microsoft.com/en-us/windows/release-health/windows-server-release-info
- Windows Server 2012 ESU end: https://learn.microsoft.com/en-us/windows/release-health/status-windows-server-2012
- Extended Security Updates dates: https://learn.microsoft.com/en-us/lifecycle/faq/extended-security-updates

A lifecycle assessment is advisory metadata until scan collection and reporting are wired to it. Unknown or special lifecycle cases must never be presented as confirmed supported.

## Inventory presentation

Inventory API responses now include an advisory lifecycle assessment, and the inventory table and CSV export display its status, support-end date (when known), explanation, and evidence note. The assessment uses the OS product string and numeric build recorded during AD discovery. Windows client build extraction accepts the AD version forms `10.0 (26100)` and a plain five-digit build; unrecognized values remain Unknown. Server rules currently classify by recorded server product family.

The evidence note explicitly states that the result is based on AD-reported data and is not live endpoint verification. This field is not a compliance result, patch scan result, or proof of ESU entitlement. Do not use it alone to authorize deployment.
