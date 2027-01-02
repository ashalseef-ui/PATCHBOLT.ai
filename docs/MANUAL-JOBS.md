# Manual job foundation

## Current scope

PatchBolt can persist manual job requests and target snapshots. The current HTTP API exposes only a **queue-recording** action for online and offline scan requests. It does not start remote processes, contact endpoints, run Windows Update Agent, copy packages, restart devices, or schedule work.

Deployment and restart job types are not accepted by the HTTP queue API. Those workflows remain disabled until their own desktop-parity safety gates and tests are implemented.

## Queue a manual scan

```http
POST /api/jobs/manual-scan
Content-Type: application/json

{
  "type": "OnlineScan",
  "targets": [
    {
      "hostname": "WS-001",
      "adObjectGuid": "00000000-0000-0000-0000-000000000001"
    }
  ]
}
```

- Requires the Operator role.
- Accepts only `OnlineScan` or `OfflineScan`.
- Accepts 1–5,000 targets; hostnames and GUIDs must be valid and hostnames unique.
- Re-reads central inventory and requires the current hostname-to-AD-objectGUID association to match each submitted target.
- Refreshes Microsoft's official Product Lifecycle catalogue before creating the scan job. If refresh fails, the request is blocked and no job is queued; the last-known-good active snapshot remains available.
- Persists the requesting Windows identity, job type, correlation ID, and target identity snapshot.
- Enforces one active job per endpoint with a SQLite partial unique index and a transaction.
- Returns `executionEnabled: false`. A successful response means only that a queue record was created.

## Read a job

```http
GET /api/jobs/{id}
```

Requires Operator. The requesting account can read its own job; Administrators can read any job. Job IDs are opaque GUIDs.

## Administrator job console

Administrators have a separate console at **Administrator jobs**. Its server-side API is administrator-only:

- `GET /api/admin/manual-jobs` supports bounded paging (`take` 1–100, `skip` 0–100,000), job type, persisted state, inclusive UTC date range, requesting identity, target hostname, and combined job-ID/endpoint search. The repository may read one additional record as a lookahead to calculate `hasMore`; that 101st record is never included in the API response.
- `GET /api/admin/manual-jobs/{id}` returns persisted job and target details. AD object GUIDs are intentionally omitted from this administrator display DTO. Common credential forms in free-text outcomes, progress and job audit outcomes (including key/value fields, Bearer/Basic values, URL user-info, JWT-like tokens and PEM private-key blocks) are redacted before display.
- The console displays the states actually supported by the domain: Queued, Running, StopRequested, Done, Incomplete, Failed and Cancelled. There is no separate Blocked job state.
- The existing cancellation route is reused: queued jobs can be cancelled; running jobs accept a stop request; terminal jobs cannot be reopened. A stop request is not represented as completed cancellation without worker acknowledgement.
- Evidence is explicitly labelled as queue/persisted workflow state only. The console does not query endpoints or claim that a scan, deployment or other remote action succeeded.

## Cancel or request stop

`POST /api/jobs/{id}/cancel` requires Operator. An operator may act only on their own jobs; Administrators may act on any job. A queued job transitions to Cancelled and releases its active endpoint locks. A running job transitions to StopRequested; a future worker must observe that signal between operations and complete verified cleanup. Terminal jobs and jobs already stopping reject duplicate requests.

Because the execution worker is not implemented, the current API can only cancel a queued record or record a stop request for a running record. It never sends a remote cancellation command or contacts an endpoint.

## State and progress

Persisted states are `Queued`, `Running`, `StopRequested`, `Done`, `Incomplete`, `Failed`, and `Cancelled`. Terminal transitions release the active endpoint lock. Per-target progress is bounded to 0–100 and a 512-character message.

The state and progress repository is a foundation, not an execution engine. A future worker must revalidate endpoint identity immediately before contact, check cancellation between operations, preserve per-target outcomes, verify remote task and temporary-file cleanup, and audit every transition. A queued record must never be interpreted as a completed scan.

## Scan result and inventory update contract

When real scan execution is implemented, a successful scan must produce a bounded, validated result tied to the job target and the independently verified endpoint identity. The result must include the endpoint-reported OS product name, edition, version and build needed for lifecycle assessment, plus collection time and evidence source.

The application has a transport-neutral schema-v1 parser for successful scan payloads. It requires the endpoint name, OS product, edition, version, numeric build, explicit online/offline scan mode, timezone-qualified collection timestamp, pending-reboot flag and bounded update list. It rejects failed scans, duplicate JSON properties, malformed values and oversized payloads. Read-only Windows Update policy indicators are parsed separately from update results.

A fixed Windows PowerShell 5.1-compatible producer now lives at `scripts/Invoke-PatchBoltEndpointScan.ps1`. It emits that schema for online scans using the endpoint's configured/default Windows Update source, or offline scans using a staged `wsusscn2.cab` when an `offline.flag` is present. It reads OS edition/version/build and reboot indicators, and records Windows Update policy indicators without changing policy or service settings. The central worker must refresh the Microsoft lifecycle catalogue before invoking it; the script itself does not perform or bypass that central prerequisite. This producer is not yet invoked remotely: no remote scan worker, result persistence, API or endpoint access is enabled.

The central database now has a transactional successful-result persistence component and schema migration. It stores bounded scan JSON, job/target identity, approved baseline ID, lifecycle snapshot ID, lifecycle status/date/message and collection/persistence timestamps. In one transaction it rechecks the running scan target, current imported AD identity, current approved baseline and still-active catalogue snapshot backed by a successful catalogue sync run; rejects scan evidence older than 30 minutes or more than two minutes in the future; derives lifecycle from the records in that exact snapshot; inserts the result; updates the inventory last-scan timestamp; marks the target complete; finalizes the parent job when appropriate; and writes the audit event. A stale catalogue, identity mismatch or non-Verified identity assessment is rejected.

The inventory read model now joins each device to its latest successful result for the same current AD object identity. It exposes scan-verified OS product, edition, version, build, scan mode, pending-reboot state and missing-update count separately from AD-reported OS fields. Build/edition filters and scan recency use the successful scan record where available. Lifecycle assessment prefers scan-verified OS facts and falls back to explicitly labelled AD-reported facts when no successful scan exists. CSV exports include both sets of facts. An authenticated Viewer endpoint, `GET /api/devices/{hostname}/latest-scan`, returns the full latest successful scan including its missing-update list and lifecycle catalogue snapshot provenance; it returns no stale result belonging to a different current AD object identity.

This is an internal persistence/read integration, not an enabled worker or API. It is not yet invoked by remote execution, and it does not make queued jobs into real scans. The latest-successful result is preserved because only a successful running target can insert a result; failed, incomplete and cancelled paths must not call this method. AD discovery fields remain separate from scan-verified endpoint facts.

## Operational boundary

Do not expose the host to the public internet. Use IIS Windows Authentication over HTTPS, configured domain group mappings, restricted service identity, protected SQLite directory ACLs, and the management VLAN. No production domain names, group names, credentials, or host details belong in source control.
