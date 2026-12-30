# Implementation roadmap

- [x] Establish a separate web solution and project boundaries.
- [x] Add IIS-hosted Windows Authentication expectation and authenticated API fallback policy.
- [x] Add central SQLite inventory read model and dashboard UI shell.
- [ ] Add identity-to-role mapping and authorization policy tests.
- [ ] Extract reusable endpoint/domain logic from the desktop application into testable services.
- [ ] Add AD discovery and safe endpoint inventory.
- [ ] Add manual scan workflow with job ownership, cancellation, progress, and audit.
- [ ] Add package repository and package verification pipeline.
- [ ] Add manual deployment workflow with explicit target selection, pre-checks, approval gates, and post-install verification.
- [ ] Add reporting, backup/restore, health monitoring, and operational hardening.
- [ ] Validate at representative scale across multiple VLANs before production rollout.

No endpoint operation should be exposed until the corresponding authorization, audit, safety, cancellation, and integration tests exist.
