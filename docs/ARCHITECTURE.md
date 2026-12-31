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

1. The web UI is a client. It must not contain patching or endpoint-management logic.
2. Application services own workflows. Controllers/endpoints only validate transport input, authorize, invoke a use case, and return a result.
3. Core types do not depend on ASP.NET Core, WinForms, SQLite, Active Directory, or PowerShell.
4. Infrastructure implements interfaces defined by the application layer.
5. Each authorized user is identified independently by Windows Authentication. No shared login or shared browser credential is introduced. There is no four-administrator or fixed-user cap: access is governed by configured Active Directory group-to-role mappings and the role policies below. The initial four-admin group is an operational acceptance cohort, not a product limit.
6. Scan and deployment are separate operator-triggered workflows. No background schedule is assumed.
7. Endpoint operations must be explicit, cancellable, recorded in an audit trail, and safe against duplicate concurrent jobs.
8. Server/DC protection, endpoint identity verification, least privilege, and cleanup verification remain mandatory guardrails.

## Legacy integration

The existing desktop application is a .NET 8 WinForms executable with static global state and direct UI-to-remote-operation coupling. It cannot be loaded as a web service as-is. The migration should extract small, stateless services from the existing Core/Remote code into the new Core/Application/Infrastructure boundaries, then test those services without a UI. Do not copy WinForms files into the web project.

## Remote execution design gate

The remote execution trust boundary, service-identity model, agentless footprint, cleanup ownership and endpoint safety gates are documented in [REMOTE-EXECUTION-DESIGN.md](REMOTE-EXECUTION-DESIGN.md). It is a design and acceptance register only; no remote endpoint execution is currently enabled.
