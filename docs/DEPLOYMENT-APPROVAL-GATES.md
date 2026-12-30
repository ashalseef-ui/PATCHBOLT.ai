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

## Important implementation boundary

These rules are a safety contract, not an execution path. They do not run installers, create endpoint tasks, schedule work, or grant access to an endpoint. Until remote identity verification, Windows Authenticode verification, preflight collection, pilot result persistence, approval persistence and manual job execution are implemented and integrated, the web application must continue to deny deployment. Do not mark the manual deployment workflow complete based on these unit tests alone.

Approval events must be persisted to the central audit log with the immutable job/request identifier, selected target and package identifiers, requester, approver, decision code, and UTC time. Failed or denied attempts must also be auditable. Never log secrets, package contents, or authentication tokens.
