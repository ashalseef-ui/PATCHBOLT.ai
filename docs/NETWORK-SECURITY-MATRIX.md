# Management network and security review matrix

This is a deployment-planning template for the agentless PatchBolt host. It is not a firewall change request and does not authorize endpoint execution. Validate every flow against the actual Windows Server build, domain topology, VLAN ACLs, Windows Firewall policy and EDR/XDR telemetry before enabling any remote operation.

## Network zones

Record the real values during the target-environment review; do not commit production addresses or hostnames to this repository.

| Zone | Example role | Approved source | Approved destination |
|---|---|---|---|
| Admin workstations | Four administrator/operator PCs | Managed admin VLAN | PatchBolt IIS host only |
| PatchBolt host | IIS, application services, central SQLite and package storage | Dedicated server VLAN | Approved domain controllers and approved endpoint VLANs |
| Domain controllers | AD DS, DNS, Kerberos and directory services | DC VLAN | PatchBolt host as required by domain policy |
| Managed endpoints | Windows 10/11 workstations across multiple VLANs | User/workstation VLANs | PatchBolt host only for approved job callbacks/result retrieval |
| Backup target | Protected backup volume or server | Backup operator / PatchBolt host during controlled backup | Separate protected storage zone |

## Required flow review

| Flow | Purpose | Protocol/port to validate | Default decision |
|---|---|---|---|
| Admin workstation → PatchBolt | Browser UI and API | HTTPS 443 (or the explicitly configured internal TLS listener) | Allow only managed admin subnets |
| PatchBolt → Domain Controller | Windows authentication, Kerberos and AD discovery | Domain-approved DNS/Kerberos/LDAP/LDAPS requirements; confirm actual DC locator and signing policy | Allow only designated DCs |
| PatchBolt → Endpoint | Future agentless staging and one-shot task management | SMB ADMIN$ and remote Task Scheduler/RPC; validate TCP 445, RPC endpoint mapper TCP 135 and the configured dynamic RPC range | Deny until execution acceptance and EDR review |
| PatchBolt → Endpoint | Future read-only identity/preflight probe | Select and validate one supported remote management transport; do not open both DCOM/RPC and WinRM without a documented requirement | Deny until independently tested |
| PatchBolt → Backup target | Controlled backup copy | Approved SMB or storage protocol | Allow only the dedicated backup destination |
| Admin workstation → Endpoint | Direct endpoint management | Not required for normal PatchBolt web operation | Deny by default |

The web browser must not need direct SMB, RPC, WMI or WinRM access to endpoints. Endpoint operations, when eventually approved, originate from the PatchBolt host under its dedicated restricted execution identity. Do not use unconstrained delegation, CredSSP, Domain Admin or broad workstation-to-workstation rules.

## VLAN matrix to complete

Create one row for each source/destination VLAN pair. Use exact subnets in the controlled change record, not in this public repository.

| Source VLAN | Destination VLAN | Source hosts/service identity | Destination hosts | Protocol and ports | Direction | Business purpose | EDR telemetry reviewed | Owner / approval | Test result |
|---|---|---|---|---|---|---|---|---|---|
| Admin | PatchBolt | Managed admin devices | IIS host | HTTPS 443 | Inbound to host | Browser UI/API | Pending | Pending | Pending |
| PatchBolt | Domain Controllers | IIS/app identity | Designated DCs | Domain-approved AD/auth flows | Outbound | Windows auth and read-only discovery | Pending | Pending | Pending |
| PatchBolt | Workstation VLAN A | Restricted execution identity | Approved workstations | SMB/RPC only after approval | Outbound | Future manual job staging | Not approved | Pending | Blocked |
| PatchBolt | Workstation VLAN B | Restricted execution identity | Approved workstations | SMB/RPC only after approval | Outbound | Future manual job staging | Not approved | Pending | Blocked |

## Validation and change controls

- Confirm the IIS host has a static, managed identity, TLS certificate, Windows Authentication configuration and restricted app-pool ACLs.
- Confirm AD discovery is read-only and scoped to the configured OU/search base; no directory writes are required.
- Identify the gMSA or equivalent execution identity separately from the IIS app-pool identity. Document exact local rights and target OU/group scope.
- Confirm the Windows Firewall and VLAN ACL policy for each intended source/destination pair. Do not open the full dynamic RPC range unless the approved design requires it; document any restricted RPC range and prove compatibility.
- Capture a baseline of SMB, RPC, Task Scheduler, PowerShell, WMI/WinRM and EDR/XDR events during a controlled pilot.
- Verify the EDR/XDR product does not block the workflow, then document any detections. Never create broad exclusions or disable protection to make the workflow pass.
- Test one workstation in each management VLAN and confirm unreachable, denied and partial failures are reported as distinct outcomes.
- Verify that no endpoint service, firewall rule, local policy or domain GPO is silently enabled or changed.
- Obtain network, endpoint-security and AD-owner approval before opening any endpoint execution flow.

## Go-live gate

All endpoint-directed flows remain denied until the remote execution adapter, independent identity verification, ownership/cancellation/cleanup tests, EDR/XDR review, network tests and explicit manual-job approval gates are complete. This matrix is a review aid, not evidence that any port is currently open or required in every environment.
