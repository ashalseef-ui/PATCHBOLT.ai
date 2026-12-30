# Audit history

PatchBolt writes operational audit events to the central SQLite database. Events currently cover Active Directory discovery preview and selected inventory imports, including successful completion, cancellation, rejected selections, identity conflicts, and failures. Actor names come from the authenticated Windows identity; event payloads intentionally store bounded outcome text and exception type rather than stack traces or secrets.

The administrator-only API endpoint `GET /api/audit` returns the newest 1–200 events. Optional `actor` and `action` filters perform parameterized substring matching. The dashboard audit page is visible only to users mapped to the Administrator role. The API independently enforces the same role, so hiding the navigation item is not a security control.

This is an operational audit foundation, not yet a tamper-proof or compliance-grade logging system. Production hardening still needs restricted database ACLs, retention/export policy, backup protection, centralized forwarding or append-only storage, and auditing of authentication/authorization denials and future scan/deployment lifecycle transitions.
