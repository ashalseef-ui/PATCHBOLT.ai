# Architecture boundaries

```
Browser (each admin's own Windows account)
        |
      HTTPS
        |
IIS + PatchBolt.Web (Windows Authentication)
        |
PatchBolt.Application (use cases / authorization boundaries)
        |
PatchBolt.Core (domain types and invariants)
        |
PatchBolt.Infrastructure (database, AD, remote execution adapters)
        |
Managed Windows endpoints (agentless; only approved protocols)
```

## Rules
## Product scope and operating decisions

- The first delivery milestone is agentless Windows 10/11 domain-workstation patch management across multiple VLANs. Active Directory discovery/import is the current discovery path.
- Domain subnet sweeps and DHCP/ARP discovery are optional future discovery capabilities; they are not part of the current milestone.
- Workgroup and Wi-Fi-connected Windows endpoint support are future capabilities. Do not add their authentication or transport paths to the current implementation.
- The central package repository is hosted on the PatchBolt server. The server is the authoritative package store; endpoints must not independently fetch vendor packages.
- Manual scan and manual deployment remain separate operator-triggered workflows. Scheduling and unattended operation are not in the current scope.
- Bandwidth caps and concurrency limits are approved deployment safeguards. Add them when real transfer/execution is implemented, with conservative configurable defaults, operator visibility, and bounded global/per-subnet concurrency. Do not add unused controls to the queued-job foundation.


1. The web UI is a client. It must not contain patching or endpoint-management logic.
2. Application services own workflows. Controllers/endpoints only validate transport input, authorize, invoke a use case, and return a result.
3. Core types do not depend on ASP.NET Core, WinForms, SQLite, Active Directory, or PowerShell.
4. Infrastructure implements interfaces defined by the application layer.
5. Each administrator is identified independently by Windows Authentication. No shared admin login or shared browser credential is introduced.
6. Scan and deployment are separate operator-triggered workflows. No background schedule is assumed.
7. Endpoint operations must be explicit, cancellable, recorded in an audit trail, and safe against duplicate concurrent jobs.
8. Server/DC protection, endpoint identity verification, least privilege, and cleanup verification remain mandatory guardrails.

## Legacy integration

The existing desktop application is a .NET 8 WinForms executable with static global state and direct UI-to-remote-operation coupling. It cannot be loaded as a web service as-is. The migration should extract small, stateless services from the existing Core/Remote code into the new Core/Application/Infrastructure boundaries, then test those services without a UI. Do not copy WinForms files into the web project.

## Remote execution design gate

The remote execution trust boundary, service-identity model, agentless footprint, cleanup ownership and endpoint safety gates are documented in [REMOTE-EXECUTION-DESIGN.md](REMOTE-EXECUTION-DESIGN.md). It is a design and acceptance register only; no remote endpoint execution is currently enabled.
