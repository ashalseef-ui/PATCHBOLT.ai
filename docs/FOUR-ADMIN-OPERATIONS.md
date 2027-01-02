# Shared-host, four-administrator operating model

## Intended access model

PatchBolt.ai is hosted once on an internal Windows Server/IIS host. Four administrators use their own managed domain PCs and open the same internal HTTPS site using the host's approved DNS name or IP. They do not receive a desktop EXE, local application installation, source code or direct database access.

Use individual domain accounts. Do not create a shared administrator account. IIS Windows Authentication identifies each user; server-side group mapping assigns Viewer, Operator, Approver or Administrator. Application authorization is enforced on the API, not only by hiding UI controls.

## Host responsibilities

The host owns:
- IIS site, TLS certificate and Windows Authentication configuration.
- PatchBolt application files and controlled deployment process.
- Central SQLite database and package repository on protected data storage.
- Application-pool identity and narrowly scoped AD read permissions.
- Audit records, backups and readiness monitoring.
- Any future remote execution identity, which must be separate from the app-pool identity where permissions differ.

Administrators access the application through the browser. They should not have routine filesystem access to the application directory, SQLite database or package repository. Package uploads use the authenticated application API. Administrators manage the publisher allowlist and perform manual signature verification; packages remain non-deployable while authoritative signer-to-artifact binding and the other deployment evidence gates are incomplete.

## Role allocation worksheet

Record actual domain group names only in the protected server configuration and controlled operations record, never in this public repository.

| Admin account | Domain group mapping | PatchBolt role | Approval boundary |
|---|---|---|---|
| Admin 1 | Configure on host | Administrator | User/role, audit and identity lifecycle administration |
| Admin 2 | Configure on host | Operator | Discovery, inventory and future manual scan request |
| Admin 3 | Configure on host | Operator | Discovery, inventory and future manual scan request |
| Admin 4 | Configure on host | Viewer or Operator | Assign least privilege required |

Approver is a separate role for reviewing and approving deployment requests. Requests remain blocked until all evidence gates pass; Administrator is separately required for package trust policy, audit and identity administration. Do not assign Approver as a substitute for Administrator. Confirm role inheritance and deny-by-default behavior with the actual nested AD groups and cross-domain trust topology.

## Initial host setup checklist

- Publish the application to an internal Windows Server with a supported IIS hosting bundle.
- Bind the site to HTTPS and install a certificate trusted by all four admin PCs.
- Enable Windows Authentication and disable anonymous access for application routes; retain only the documented anonymous health/readiness probes.
- Configure real domain-group-to-role mappings in protected server-side configuration.
- Create a dedicated application-pool identity with minimum filesystem and AD read permissions.
- Keep the database and package repository outside the web root; restrict write access to the app-pool identity and Administrators.
- Configure protected backups on a separate volume or host and perform a controlled restore drill.
- Confirm each of the four admins can sign in with their own account and sees only the permissions assigned to that account.
- Test that a Viewer cannot invoke Operator/Administrator APIs directly and that role changes take effect according to the site's authentication/token refresh behavior.
- Confirm the host is reachable only from approved admin and management networks; do not publish it to the public internet.

## Current functional boundary

The shared-host browser model and foundation APIs are implemented, but this document is not a production installation certification. AD/IIS nested-group validation, the real gMSA delegation test, production TLS and ACL review, EDR/XDR approval, controlled restore drill, endpoint identity verification and manual scan execution remain deployment gates. Manual scan request/queue foundations exist; they do not yet perform an endpoint scan. Deployment and unattended automation remain unavailable.


## Read-only host preflight

Before the four-admin acceptance session, run the read-only host report from an elevated PowerShell session on the IIS host. It inspects the site and application-pool state, HTTPS/HTTP bindings, site-level Windows/anonymous authentication flags, configured paths, and ACL entries. It does not change host configuration or endpoint state.

Example (replace paths and names with the actual protected host configuration):

```powershell
.\scripts\Test-PatchBoltHostReadiness.ps1 `
  -SiteName 'PatchBolt' `
  -AppPoolName 'PatchBolt' `
  -ApplicationRoot 'C:\inetpub\PatchBolt' `
  -DataRoot 'D:\ProgramData\PatchBolt.ai' `
  -PackageRoot 'E:\PatchBolt-Packages' `
  -ReadinessUrl 'https://patchbolt.internal/health/ready'
```

Review the JSON output securely; ACL entries can disclose domain account and group names. The script does not print passwords or secret configuration. A successful report is not a production approval: confirm the TLS certificate chain/expiry and client trust, effective route-level health exceptions, app-pool identity permissions, nested AD group behavior, firewall boundaries and EDR/XDR approval separately. Keep the report with the deployment evidence in an access-controlled location, not in this public repository.
