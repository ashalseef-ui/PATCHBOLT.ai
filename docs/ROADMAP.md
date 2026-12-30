# Implementation roadmap

- [x] Establish a separate web solution and project boundaries.
- [x] Add IIS-hosted Windows Authentication expectation and authenticated API fallback policy.
- [x] Add central SQLite inventory read model and dashboard UI shell.
- [x] Add domain-group role policies (Viewer, Operator, Approver, Administrator).
- [x] Add read-only Active Directory discovery preview; no endpoint write or remote execution.
- [x] Add explicit AD-to-inventory import with a fresh AD re-query and objectGUID identity conflict protection.
- [x] Add durable audit event storage, bounded administrator-only query API, and dashboard activity view for discovery/import operations.
- [ ] Add identity-to-role mapping integration tests against Windows/IIS.
- [ ] Add AD discovery tests for stale records, disabled accounts, server/DC classification and malformed names.
- [ ] Extract reusable endpoint/domain logic from desktop application into testable services.
- [ ] Add manual scan workflow with job ownership, cancellation, progress, and audit.
- [ ] Add package repository and package verification pipeline.
- [ ] Add manual deployment workflow with explicit target selection, pre-checks, approval gates, and post-install verification.
- [ ] Add reporting, backup/restore, health monitoring, and operational hardening.

No endpoint operation should be exposed until the corresponding authorization, audit, safety, cancellation, and integration tests exist.
