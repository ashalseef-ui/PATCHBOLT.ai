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
- Persists the requesting Windows identity, job type, correlation ID, and target identity snapshot.
- Enforces one active job per endpoint with a SQLite partial unique index and a transaction.
- Returns `executionEnabled: false`. A successful response means only that a queue record was created.

## Read a job

```http
GET /api/jobs/{id}
```

Requires Operator. The requesting account can read its own job; Administrators can read any job. Job IDs are opaque GUIDs.

## State and progress

Persisted states are `Queued`, `Running`, `StopRequested`, `Done`, `Incomplete`, `Failed`, and `Cancelled`. Terminal transitions release the active endpoint lock. Per-target progress is bounded to 0–100 and a 512-character message.

The state and progress repository is a foundation, not an execution engine. A future worker must revalidate endpoint identity immediately before contact, check cancellation between operations, preserve per-target outcomes, verify remote task and temporary-file cleanup, and audit every transition. A queued record must never be interpreted as a completed scan.

## Operational boundary

Do not expose the host to the public internet. Use IIS Windows Authentication over HTTPS, configured domain group mappings, restricted service identity, protected SQLite directory ACLs, and the management VLAN. No production domain names, group names, credentials, or host details belong in source control.
