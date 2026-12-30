# PatchBolt.ai

Agentless enterprise patch-management platform for centrally managed Windows endpoints.

> Status: foundation scaffold. No endpoint scan or deployment operation is exposed yet. Remote execution will be introduced only behind authenticated, audited application services and explicit operator actions.

## Architecture

- `src/PatchBolt.Web`: browser UI and HTTP host
- `src/PatchBolt.Application`: use cases and service contracts
- `src/PatchBolt.Core`: domain models and invariants
- `src/PatchBolt.Infrastructure`: persistence and integration adapters
- `tests`: automated tests
- `deployment`: Windows Server/IIS deployment guidance

The existing desktop PatchBolt application remains separate. Its current WinForms UI and static application state are not safe to host directly in a multi-user web process; reusable logic must be extracted behind explicit interfaces before being shared.

## Initial development target

.NET 8, Windows Server hosting, IIS with Windows Authentication, server-side shared state, individual administrator identities, and browser access over HTTPS.

Do not commit credentials, production hostnames, private network maps, certificates, or real endpoint inventories to this public repository.
