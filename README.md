# PatchBolt.ai

Agentless enterprise patch-management platform for centrally managed Windows endpoints.

> Status: foundation scaffold. The API can record an authenticated manual online/offline scan request, but does not execute it or contact endpoints. Deployment and restart remain unavailable. Remote execution will be introduced only behind authenticated, audited application services and explicit operator actions.

## Current foundation capabilities

- IIS Windows Authentication with Viewer, Operator, Approver and Administrator domain-group policies.
- Read-only Active Directory computer discovery and explicit server-side revalidated inventory import.
- Central SQLite inventory with composable filters, grouping and administrator-shared saved views.
- AD identity lifecycle history, guarded hostname-reuse retirement and independent hardware UUID validation rules.
- Administrator-only audit and identity history views; authenticated authorization denials are audited.
- Persistent manual job records, tested state transitions, bounded per-endpoint progress and transactional active-job locks (no worker or remote execution yet).
- Light, responsive elevated-glass browser interface for multiple administrators using one hosted instance.
- Central content-addressed package library with authenticated uploads, server-computed SHA-256 verification, Administrator-managed publisher allowlisting and manual Windows signature verification. Package trust is still incomplete without authoritative signer-to-exact-artifact binding; packages are not deployable.

These are foundation capabilities only. The manual scan API creates a queue record only; independent endpoint identity verification and remote scan/deployment/restart execution remain gated and are not exposed.

See [MANUAL-JOBS.md](docs/MANUAL-JOBS.md) for the queue API and no-execution boundary, and [PACKAGE-REPOSITORY.md](docs/PACKAGE-REPOSITORY.md) for package upload, hash verification, IIS limits and publisher-trust gates.

## Architecture

- `src/PatchBolt.Web`: browser UI and HTTP host
- `src/PatchBolt.Application`: use cases and service contracts
- `src/PatchBolt.Core`: domain models and invariants
- `src/PatchBolt.Infrastructure`: persistence and integration adapters
- `tests`: automated tests
- `deployment`: Windows Server/IIS deployment guidance

The existing desktop PatchBolt application remains separate. Its current WinForms UI and static application state are not safe to host directly in a multi-user web process; reusable logic must be extracted behind explicit interfaces before being shared.

## Current web development target

.NET 10 LTS (latest validated servicing baseline: 10.0.16), Windows Server hosting, IIS with Windows Authentication, server-side shared state, individual administrator identities, and browser access over HTTPS. Build and test with the .NET 10 SDK; keep the runtime and Hosting Bundle current with Microsoft's servicing releases.

Do not commit credentials, production hostnames, private network maps, certificates, or real endpoint inventories to this public repository.
