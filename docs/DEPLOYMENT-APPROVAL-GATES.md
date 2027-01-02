# Manual deployment approval gates

This document records the application-level approval contract. It does not claim that remote package installation or fleet deployment is implemented.

A deployment must be denied unless all applicable facts are positively established:

1. The operator explicitly selected both target endpoints and update packages.
2. Each endpoint has independently verified identity. An AD objectGUID association alone is not proof of the responding endpoint.
3. Each package's stored bytes have passed a fresh SHA-256 and size verification.
4. The package has passed the configured trusted-publisher Authenticode policy. A matching file extension or an allowlisted publisher string alone is insufficient.
5. Every selected endpoint passed current preflight checks, including server/domain-controller protection, pending reboot, servicing state, power and disk-space rules.
6. If policy requires a pilot, the pilot must complete successfully before fleet approval.
7. An account with the Approver role authorizes the request.
8. Requester and approver identities must both be present and must be different. Self-approval is denied case-insensitively.

The UI-independent `DeploymentApprovalRules` service evaluates these facts and returns a stable denial code. Unit tests cover each individual gate, pilot-required and pilot-optional cases, missing identities, and self-approval.

## Current implementation status

The control plane now accepts explicit operator selections and persists a preflight request. The server evaluates the available package and endpoint records, including package signature evidence freshness, endpoint scan freshness and identity association, workstation role, OS type, lifecycle status, pending reboot, selected-update presence and active-job conflicts. It stores the evidence snapshot and blocker list with the request. Approver and Administrator review actions are role-gated, self-approval is rejected, state transitions are transactional, and request/review/decision events are audited.

The following evidence remains deliberately unavailable and therefore blocks approval:

- A current live endpoint identity probe. Imported AD inventory and a previously stored scan are not proof of the currently responding endpoint. Remote transport is not enabled by this workflow.
- Current free disk capacity, AC-power state, required service state and active servicing-process state.
- Authoritative signer-to-exact-artifact binding, beyond the existing signature/publisher fields.
- Trusted OS, edition, architecture and build applicability evidence bound to the exact package hash and update identity.
- Persisted successful pilot evidence.

The preflight policy has explicit PASSED, BLOCKED and WARNINGS outcomes. The integrated request repository never clears a blocker based on untrusted catalogue metadata. Until all required evidence is available, requests remain Blocked and cannot be approved.

## Important implementation boundary

These rules are a safety contract, not an execution path. They do not run installers, create endpoint tasks, schedule work, or grant access to an endpoint. Until the missing live evidence collection and trusted applicability/pilot evidence are implemented and validated, the web application must continue to deny approval for requests with blockers and must not execute deployment. Do not treat an Approved request as an execution job.

Approval events must be persisted to the central audit log with the immutable job/request identifier, selected target and package identifiers, requester, approver, decision code, and UTC time. Failed or denied attempts must also be auditable. Never log secrets, package contents, or authentication tokens.
