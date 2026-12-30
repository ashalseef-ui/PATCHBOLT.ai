# Implementation roadmap

- [x] Establish a separate web solution and project boundaries.
- [x] Add IIS-hosted Windows Authentication expectation and authenticated API fallback policy.
- [x] Add central SQLite inventory read model and dashboard UI shell.
- [x] Add domain-group role policies (Viewer, Operator, Approver, Administrator).
- [x] Add read-only Active Directory discovery preview; no endpoint write or remote execution.
- [ ] Add durable audit events for sign-in, discovery, role denial, scan, and deployment.
- [ ] Add identity-to-role mapping integration tests against Windows/IIS.
- [ ] Add AD discovery tests for stale records, disabled accounts, server/DC classification and malformed names.
- [ ] Add safe inventory import with AD objectGUID identity protection.
- [ ] Extract reusable endpoint/domain logic from desktop application into testable services.
- [ ] Add manual scan workflow with job ownership, cancellation, progress, and audit.
- [ ] Add package repository and package verification pipeline.
- [ ] Add manual deployment workflow with explicit target selection, pre-checks, approval gates, and post-install verification.
- [ ] Add reporting, backup/restore, health monitoring, and operational hardening.
- [ ] Validate at representative scale across multiple VLANs before production rollout.

No endpoint operation should be exposed until the corresponding authorization, audit, safety, cancellation, and integration tests exist.
