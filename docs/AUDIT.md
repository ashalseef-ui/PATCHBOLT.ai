# Audit history

PatchBolt writes operational audit events to the central SQLite database. Events currently cover Active Directory discovery preview, selected inventory imports, and explicit endpoint identity retirement, including successful completion, cancellation, rejected selections, identity conflicts, stale retirement preconditions, and failures. Actor names come from the authenticated Windows identity; event payloads intentionally store bounded outcome text and exception type rather than stack traces or secrets.

Authenticated authorization denials are also recorded by the authorization result handler. The handler does not log unauthenticated challenge traffic, and an audit-write failure never grants access: the default authorization handler still returns Forbidden.

The administrator-only API endpoint GET /api/audit returns the newest 1–200 events. Optional actor and action filters perform parameterized substring matching. The dashboard audit page is visible only to users mapped to the Administrator role. The API independently enforces the same role, so hiding the navigation item is not a security control.

This remains an operational audit foundation, not tamper-proof or compliance-grade logging. Production hardening still needs restricted database ACLs, retention/export policy, backup protection, centralized forwarding or append-only storage, and audit coverage for future scan/deployment lifecycle transitions. A separate audit event schema with immutable target and correlation fields is also still required before high-assurance claims.
