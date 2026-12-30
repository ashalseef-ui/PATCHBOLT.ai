# PatchBolt restore drill worksheet

This worksheet records a controlled restore exercise. Completing the worksheet template is not evidence that a restore has been performed. Do not run a restore against production data without an approved change, a verified backup and an independent rollback plan.

## Exercise record

| Field | Value |
|---|---|
| Change / exercise reference | [record] |
| Date and time (UTC) | [record] |
| Operator | [record] |
| Reviewer / approver | [record] |
| Source backup identifier | [record] |
| Backup SHA-256 manifest location | [protected location] |
| Source host / Windows Server build | [record] |
| Restore target / IIS version | [record] |
| Database and package storage volumes | [record] |
| Start / finish time | [record] |
| Recovery duration | [record] |
| Result | Not started / Pass / Fail / Incomplete |

Do not enter credentials, secrets, private keys, or production endpoint lists in this repository.

## Pre-restore checks

- [ ] Approved change and maintenance window exist.
- [ ] Backup is stored off the live data volume and accessible to the restore operator.
- [ ] Backup manifest exists and every recorded file hash/size has been validated.
- [ ] Backup includes SQLite database and central package content from the same consistent backup.
- [ ] Target Windows Server/IIS build and hosting prerequisites are recorded.
- [ ] Target data and rollback paths are separate and protected.
- [ ] Current target data has a separate pre-restore backup.
- [ ] App pool name and initial state are recorded.
- [ ] Application-pool identity and filesystem ACLs are reviewed.
- [ ] Restore command and explicit confirmation switch are reviewed by a second operator.

## Execution evidence

| Check | Expected evidence | Actual evidence / reference | Result |
|---|---|---|---|
| IIS pool stopped | Pool state reports Stopped before copy | [record] | Pending |
| Pre-restore copy | Robocopy result and rollback path | [record] | Pending |
| Restore copy | Robocopy exit code below 8 | [record] | Pending |
| Hash verification | All restored files match manifest | [record] | Pending |
| SQLite integrity | PRAGMA quick_check(1) returns ok | [record] | Pending |
| Schema readiness | /health/ready returns ready | [record] | Pending |
| Inventory | Expected device count and identity history visible | [record] | Pending |
| Audit history | Expected audit records visible | [record] | Pending |
| Job history | Expected manual job records and target progress visible | [record] | Pending |
| Package repository | Expected package metadata and content hashes match | [record] | Pending |
| Windows authentication | Four named admin accounts can authenticate | [record] | Pending |
| Authorization | Each account has only its assigned role and API access | [record] | Pending |
| IIS state | Pool is restored to its original running/stopped state | [record] | Pending |

## Failure and recovery

If any hash, database integrity, schema, package or authorization check fails:
1. Stop the exercise and do not enable endpoint execution.
2. Preserve the original backup, restore output and pre-restore rollback copy.
3. Record the failing command, timestamp, error and affected file/table without including secrets.
4. Restore the pre-restore copy only under a separately approved recovery action.
5. Re-run integrity and readiness checks before reopening access.

## Review and sign-off

| Role | Name / ticket reference | Decision | Date |
|---|---|---|---|
| Exercise operator | [record] | [record] | [record] |
| Infrastructure reviewer | [record] | [record] | [record] |
| Application owner | [record] | [record] | [record] |
| Security reviewer | [record] | [record] | [record] |

A successful restore drill must be repeated after material changes to schema, package storage layout, backup tooling or hosting architecture. Record recovery time and compare it with the organization's approved recovery objectives.
