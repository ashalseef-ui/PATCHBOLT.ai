# Audit history

PatchBolt writes operational audit events to the central SQLite database. Events cover Active Directory discovery preview, selected inventory imports, explicit endpoint identity retirement, manual scan jobs, package artifacts, publisher allowlist changes, lifecycle catalog updates, inventory and audit CSV exports, including successful completion, cancellation, rejected selections, identity conflicts, stale retirement preconditions, and failures. Actor names come from the authenticated Windows identity; event payloads intentionally store bounded outcome text and exception type rather than stack traces or secrets.

Authenticated authorization denials are also recorded by the authorization result handler. The handler does not log unauthenticated challenge traffic, and an audit-write failure never grants access: the default authorization handler still returns Forbidden.

## Audit reporting screen

The **Audit history** page in the PatchBolt console is visible only to users mapped to the Administrator role. The API independently enforces the same role on every audit route, so hiding the navigation item is not a security control; Viewer and Operator requests receive 403 and unauthenticated requests 401.

The screen lists events newest first, 100 per page, with a **Load older events** button for further pages. Filters:

| Filter | Meaning |
| --- | --- |
| Account | Case-insensitive substring match on the recorded actor (Windows identity). |
| Action | Case-insensitive substring match on the action name. |
| Resource / target | Case-insensitive substring match on the structured resource field. |
| Result text | Case-insensitive substring match on the recorded outcome text (for example `Rejected`, `Cancelled`, `Conflict`). PatchBolt stores outcomes as bounded free text, not a fixed status code, so this is a text filter rather than a status picker. |
| From / To (UTC) | Calendar dates in UTC. *From* starts at 00:00 UTC; *To* is inclusive of the whole UTC day. |

**Apply filters** (or Enter) runs the query, **Clear filters** resets it and **Refresh history** reloads with the current inputs. Long outcomes are collapsed and can be expanded in place. Each row shows the immutable event id.

## API

All routes are GET-only, administrator-only and read-only.

`GET /api/audit` returns `{ events, hasMore, nextBeforeId, limit }`.

| Parameter | Validation |
| --- | --- |
| `take` | 1–200, default 100. |
| `actor` | ≤ 256 characters, no control characters. |
| `action` | ≤ 128 characters, no control characters. |
| `outcome` | ≤ 256 characters, no control characters. |
| `resource` | ≤ 256 characters, no control characters. |
| `from` | ISO-8601 date or instant, inclusive. No offset means UTC. |
| `to` | ISO-8601 date or instant, exclusive. Must be later than `from`. Dates must fall between 2000-01-01 and 2100-01-01 UTC. |
| `beforeId` | Positive event id: keyset cursor from `nextBeforeId` for the next older page. |

Invalid values return 400 with `{ "error": "…" }`. Filters are bound as SQL parameters; `%`, `_` and `\` in filter text are escaped and matched literally. Stored timestamps are normalized to UTC by SQLite before range comparison, so events stored with any offset filter correctly. The query reads one row beyond the page size to determine `hasMore`; it never performs an unbounded read.

`GET /api/audit/export` accepts the same `actor`, `action`, `outcome`, `from` and `to` parameters with identical validation (shared `AuditQueryRules`), plus `take` 1–5,000 (default 1,000; the console requests 5,000). It returns the newest matching events as UTF-8 CSV with columns `Id, OccurredUtc, Actor, Action, Resource, Outcome`. The page cursor is not accepted: an export covers the whole filtered set up to the limit, not only the rows currently on screen. Response headers `X-PatchBolt-Export-Rows` and `X-PatchBolt-Export-Truncated` report the row count and whether more matching events existed than the limit allowed.

The console builds the export link from the filters that produced the rows on screen, not from unsubmitted input values, so the CSV always matches the displayed result set.

Each export is itself recorded as an `Audit CSV export` event with the requesting administrator, row count, truncation flag and the names of the filter dimensions used. User-supplied filter values are deliberately excluded from this audit event because they may contain sensitive text. It is written after the rows are read, so it never appears in its own file.

### CSV safety

Every cell is quoted and embedded quotes are doubled. Values whose first non-whitespace character is `=`, `+`, `-` or `@`, or that begin with a tab, carriage return or line feed, are prefixed with `'` so spreadsheet software does not evaluate them as formulas.

### Target / resource field

Schema migration 22 adds a separate, bounded `resource` field. Existing events are preserved with an empty resource value. New audit writes can attach a stable resource identifier independently of outcome text; the field is indexed and included in listing and CSV export.

### Secrets

The export contains only the five stored audit columns. Export audit metadata records filter dimensions but never submitted filter values. Audit writers store bounded outcome text and exception types, never passwords, tokens, credentials, stack traces or package contents. The export does not join any other table.

This remains an operational audit foundation, not tamper-proof or compliance-grade logging. Production hardening still needs restricted database ACLs, retention/export policy, backup protection, centralized forwarding or append-only storage, and audit coverage for future scan/deployment lifecycle transitions. A separate audit event schema with immutable target and correlation fields is also still required before high-assurance claims.
