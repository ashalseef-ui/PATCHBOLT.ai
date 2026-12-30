# Security and authorization baseline

## Windows identity and roles

IIS Windows Authentication supplies the individual administrator identity. The application maps domain security groups to four application roles through protected server-side configuration:

- Viewer: read dashboards and endpoint inventory.
- Operator: preview discovery and (later) initiate manual scans.
- Approver: approve deployments.
- Administrator: manage PatchBolt configuration and role mappings.

Role inheritance is cumulative: Operator includes Viewer, Approver includes Operator and Viewer, and Administrator includes all lower roles. The initial group mapping is deny-by-default: an authenticated account with no configured group mapping receives no role. Configure real domain groups on the server; never commit production group names or infrastructure details. Group nesting and cross-domain trust behavior must be tested in the target AD topology.

## Discovery safety

The first AD integration is read-only preview. It uses the server's IIS application-pool identity, searches only the configured LDAP base, filters disabled and non-Windows computer accounts, excludes stale records according to configured policy, and classifies domain controllers/member servers separately. It does not create inventory records or contact endpoints. Each preview attempt is written to the central audit table with the authenticated actor and outcome.

Do not grant the application pool Domain Admin. Grant only the directory read permissions required for computer-object enumeration. Discovery configuration is server-owned; clients cannot submit arbitrary LDAP paths.

## Before operational actions

- Add immutable actor, timestamp, target, action, result and correlation ID audit records.
- Add identity-to-role mapping integration tests against Windows/IIS.
- Protect server/DC targets with explicit per-job approvals.
- Verify AD objectGUID against previously recorded endpoint identity.
- Restrict management network paths and protocols with firewall rules.
- Add job ownership, cancellation and concurrency controls.
- Keep scan and deployment as separate explicit operator workflows.
