# Windows Server / IIS deployment (current foundation)

This guide describes the current web foundation and its deployment prerequisites. It is not a production approval checklist. Scan, package acquisition, deployment and restart workflows are not implemented and must remain unavailable.

## Requirements

- Supported Windows Server with the **.NET 10.0.16 Hosting Bundle** installed (ASP.NET Core Runtime and IIS ASP.NET Core Module).
- Keep the .NET 10 Hosting Bundle current with Microsoft's security servicing releases.
- HTTPS binding with a certificate trusted by managed administrator workstations.
- Windows Authentication enabled; Anonymous Authentication disabled for the application.
- A dedicated IIS application-pool identity. Do not run the pool as Domain Admin or Local System.
- Network access limited to administrator management VLANs and the domain services needed for read-only AD discovery.
- Four or more administrators can use separate Windows accounts and browsers against the same hosted instance; do not share a login or local database copies.

## Publish

From a Windows build host with the **.NET 10 SDK**:

```powershell
dotnet restore .\PatchBolt.ai.sln
dotnet build .\PatchBolt.ai.sln -c Release
dotnet publish .\src\PatchBolt.Web\PatchBolt.Web.csproj -c Release -o .\publish
```

Deploy the published output to an IIS site configured for ASP.NET Core hosting. Create a dedicated application pool with **No Managed Code**. Configure the site's HTTPS binding and Windows Authentication. Do not expose the site to the public internet.

## Data directory and permissions

By default, the database is created at:

`C:\ProgramData\PatchBolt.ai\patchbolt.db`

Keep the database on a local, fixed NTFS volume; do not place the SQLite database on a network share or UNC path. SQLite WAL relies on local filesystem locking and shared-memory behaviour that network filesystems may not provide safely. Grant Modify access to the dedicated application-pool identity and Administrators only. Do not grant broad Users/Everyone access. Protect the database, WAL and SHM files with the same ACL. Use a consistent SQLite backup procedure and test restore before production use. Define retention and backup ownership.

## Authentication and authorization

IIS Windows Authentication supplies each administrator's individual Windows identity. The application uses server-side role mapping for Viewer, Operator, Approver and Administrator. Role mapping is deny-by-default. Configure real domain groups in a protected server-side appsettings file or another approved configuration provider; never commit production group names or infrastructure details to this public repository.

The application pool needs only the directory read permissions required for computer-object enumeration under the configured LDAP search base. Do not grant Domain Admin. Verify group nesting and cross-domain trust behaviour in the actual domain before onboarding administrators.

The health endpoint is anonymous and returns only application liveness. The UI and operational APIs require authentication and role authorization. The audit API and identity-history/retirement functions are Administrator-only.

## Current available operations

- Read-only Active Directory discovery preview.
- Explicit selection and import of AD computer objects after a fresh server-side AD query.
- Central inventory search and filters, including grouping by subnet, OS, patch status and identity state.
- Administrator-only audit history and AD identity history.
- Operator package upload and recent package metadata for MSU, CAB, MSI, MSP and EXE files; server-computed SHA-256 integrity checks and read-only Administrator repository reconciliation.
- Administrator-managed publisher allowlist and manual package signature verification. The Windows verifier checks Authenticode/catalog trust and package-byte integrity; the persisted trust decision also requires an active allowlisted signer for the package extension. This remains a partial trust gate: exact signer-to-artifact binding is not yet persisted as separate authoritative evidence, and format-specific Windows acceptance is not complete.
- Explicit Administrator identity retirement before a hostname can be associated with a different AD object GUID.

Identity retirement clears patch state and network metadata for the hostname and preserves the old AD identity in history. It does not archive old package/report data because the web platform does not yet have the desktop package/report repository. Independent physical endpoint identity verification is not implemented.

## Not yet available

- Remote endpoint identity verification.
- Manual online/offline scan.
- Complete production-grade package trust evidence, including persisted authoritative signer-to-exact-artifact binding and full format-specific Windows acceptance. Signature verification and publisher allowlisting are implemented, but deployment must continue to block while the signer-binding evidence gap remains.
- Manual deployment, approval gates, server protection, pilot/failure brake, restart or post-restart verification.
- Complete audit lifecycle for future scan/deploy jobs.
- Production backup/restore drill, audit retention/export, central log forwarding and EDR/XDR security review.

Do not enable or expose endpoint operations until their full desktop-parity safety controls, audit, cancellation, ownership, cleanup and Windows integration tests are implemented and accepted.
