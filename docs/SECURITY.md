# Security and authorization baseline

## Windows identity and roles

IIS Windows Authentication supplies the individual administrator identity. The application maps domain security groups to four application roles through protected server-side configuration:

- Viewer: read dashboards and endpoint inventory.
- Operator: preview discovery and explicitly import selected AD computer objects.
- Approver: reviews and approves deployment requests only when all deployment evidence gates pass.
- Administrator: audit access and explicit endpoint identity retirement, plus future configuration administration.

Role inheritance is cumulative: Operator includes Viewer, Approver includes Operator and Viewer, and Administrator includes all lower roles. The initial group mapping is deny-by-default: an authenticated account with no configured group mapping receives no role. Configure real domain groups on the server; never commit production group names or infrastructure details. Group nesting and cross-domain trust behavior must be tested in the target AD topology.

## Discovery and identity safety

The first AD integration is read-only preview. It uses the server's IIS application-pool identity, searches only the configured LDAP base, filters disabled and non-Windows computer accounts, excludes stale records according to configured policy, and classifies domain controllers/member servers separately. It does not create inventory records or contact endpoints. Each preview attempt is written to the central audit table with the authenticated actor and outcome.

AD objectGUID is directory identity evidence, not proof of the physical endpoint. A hostname associated with a different AD objectGUID is blocked until an Administrator explicitly retires the recorded identity using the expected GUID as a concurrency check. The old identity is retained in history, and patch status, scan timestamp, IP and subnet are cleared before a replacement can be imported. The system never silently replaces an identity.

Do not grant the application pool Domain Admin. Grant only the directory read permissions required for computer-object enumeration. Discovery configuration is server-owned; clients cannot submit arbitrary LDAP paths.

## Authorization and audit

- API route modules enforce the same role policies as the UI; hiding a navigation item is not a security control.
- Authenticated authorization denials are audited. Unauthenticated challenge traffic is not currently logged to avoid audit-table flooding.
- An audit write failure cannot turn a denied request into an allowed request.
- SQLite triggers reject ordinary UPDATE and DELETE operations against audit events. This is an application-level guardrail, not tamper-proof storage: a local administrator or someone able to replace the database can bypass it. Restrict the database and backup filesystem ACLs, protect backups, and define retention/export or central forwarding before compliance claims.

## Before endpoint operations

- Complete identity-to-role mapping integration tests against Windows/IIS and the actual domain group topology.
- Independently verify endpoint identity, including validated hardware UUID evidence and dummy OEM UUID rejection.
- Restrict management network paths and protocols with firewall rules and document the EDR/XDR-visible actions.
- Job requester ownership, queued-job cancellation, running-job stop requests, per-endpoint active-job exclusion and transactional job/target transition auditing are implemented for the queue foundation. Remote cancellation, task ownership enforcement during execution and verified endpoint cleanup remain unimplemented until a real worker is available.
- Keep scan and deployment as separate explicit operator workflows. No automatic scheduling is in scope until manual acceptance gates pass.
