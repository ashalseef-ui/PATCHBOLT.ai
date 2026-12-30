# Windows Server / IIS deployment (foundation)

This is a deployment outline, not a production approval checklist.

## Requirements

- Windows Server supported by the .NET 8 Hosting Bundle.
- IIS with the ASP.NET Core Hosting Bundle installed.
- HTTPS binding with a certificate trusted by managed administrator workstations.
- Windows Authentication enabled; Anonymous Authentication disabled.
- A dedicated IIS application-pool identity with read/write access only to the PatchBolt data directory.
- Network firewall rules limited to the management VLANs and required endpoint management protocols.

## Publish

From a Windows build host with the .NET 8 SDK:

```powershell
dotnet restore .\PatchBolt.ai.sln
dotnet build .\PatchBolt.ai.sln -c Release
dotnet publish .\src\PatchBolt.Web\PatchBolt.Web.csproj -c Release -o .\publish
```

Deploy the published output to an IIS site configured for ASP.NET Core hosting. Create a dedicated application pool with **No Managed Code**. Configure the site's HTTPS binding and Windows Authentication. Do not expose the site to the public internet.

## Data directory

By default, the database is created at:

`C:\ProgramData\PatchBolt.ai\patchbolt.db`

Grant Modify access to the dedicated application-pool identity and Administrators only. Do not grant broad Users/Everyone access. Back up the database using a consistent SQLite backup procedure.

## Authentication and authorization

The initial web host expects IIS Windows Authentication and requires an authenticated principal for API routes. This foundation does not yet implement the final PatchBolt role model. Before enabling operational actions, add explicit roles (Viewer, Operator, Approver, Administrator), group mapping, deny-by-default authorization, session protections, and audit coverage for every sensitive action. Never treat "domain authenticated" as equivalent to "authorized to deploy patches".

## Current limitations

- Dashboard is backed by a central SQLite database, initially empty.
- No AD discovery, remote scan, package acquisition, deployment, reboot, or endpoint write action is implemented in this web project yet.
- Existing WinForms static state and local-user credential persistence must not be reused in a multi-user server process.
