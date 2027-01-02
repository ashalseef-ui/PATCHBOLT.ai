# PatchBolt controlled restore-drill worksheet

> Use this worksheet for an approved restore exercise on an isolated, authorized non-production Windows Server/IIS environment. Completing this template is not evidence that a drill occurred. Do not perform a destructive restore against production as part of this exercise.

Do not enter credentials, secrets, private keys, customer data, or production endpoint lists in this repository. Store detailed evidence in the organization's approved protected evidence system and reference it below.

## 1. Exercise record

| Field | Value |
|---|---|
| Change / exercise reference | [record] |
| Date and time (UTC) | [record] |
| Operator | [record] |
| Independent witness / reviewer | [record] |
| Change approver | [record] |
| Source backup identifier / directory | [record] |
| Manifest SHA-256 and protected location | [record] |
| Source host / Windows Server build | [record] |
| Restore target / Windows Server and IIS versions | [record] |
| PowerShell edition/version | [record] |
| PatchBolt release / commit | [record] |
| Backup and restore script commits | [record] |
| Database and package storage volumes | [record] |
| Start / finish time and recovery duration | [record] |
| Approved RPO / RTO | [record] |
| Result | Not started / Pass / Pass with exceptions / Fail / Aborted |

## 2. Safety authorization — all required before restore

- [ ] Approved change, maintenance window and exercise scope are recorded.
- [ ] Target host and data directory are non-production and isolated from production traffic.
- [ ] Host identity, DNS/routing, integrations and scheduled jobs cannot write to production systems.
- [ ] Backup is protected from modification during the exercise; its source location is recorded.
- [ ] Backup manifest and all file hashes, sizes, paths and descriptor inventory have been validated.
- [ ] Target, backup and rollback paths are confirmed and do not overlap.
- [ ] Rollback destination is separate, protected and has sufficient free capacity.
- [ ] Required Windows privileges for owner, group, DACL and SACL capture/restoration are confirmed.
- [ ] IIS app-pool name and expected initial state are recorded.
- [ ] External writers (services, scheduled tasks, database maintenance and endpoint jobs) are stopped or quiesced.
- [ ] Monitoring, console access and an out-of-band recovery path are available.
- [ ] Stop authority is named: [record].

**Abort before restore** if any safety item is unchecked, target identity is uncertain, backup validation fails, rollback storage is unavailable, or external writers cannot be quiesced.

## 3. Backup under test

| Field | Value |
|---|---|
| Backup directory | [record] |
| Manifest SHA-256 | [record] |
| Backup creation timestamp (UTC) | [record] |
| Source host / data path | [record] |
| Manifest format version | [record] |
| File count / directory count | [record] |
| Backup storage protection / access review | [record] |
| Independent off-host copy (if applicable) | [record] |

Evidence references:
- [ ] Backup command and sanitized output.
- [ ] Manifest preflight and inventory/hash verification output.
- [ ] Backup audit JSONL records.
- [ ] Backup storage ACL, encryption and immutability/retention review.

## 4. Pre-restore baseline

| Check | Expected / recorded value | Evidence reference |
|---|---|---|
| Target host identity and data path | [record] | [record] |
| Target app-pool name and initial state | [record] | [record] |
| Current target data inventory/hash snapshot | [record] | [record] |
| Current SQLite integrity result | [record] | [record] |
| Current application readiness result | [record] | [record] |
| Target owner/group/DACL/SACL review | [record] | [record] |
| Free space on target and rollback volumes | [record] | [record] |
| External writers quiesced | [record] | [record] |

Reviewed restore command (redact secrets; do not include credentials):

    [paste the exact reviewed command here; do not execute before Sections 2–4 are signed off]

- [ ] A second operator reviewed the backup, target, rollback paths and explicit -ConfirmRestore switch.
- [ ] The destructive restore action and stop conditions were explained to the operator.

## 5. Restore execution and evidence

| Stage | Result (Pass/Fail/N/A) | Timestamp (UTC) | Evidence reference / notes |
|---|---|---|---|
| Manifest format, counts, paths and full inventory preflight | | | |
| All SDDL descriptors parse and descriptor inventory is complete | | | |
| IIS app pool reached Stopped state | | | |
| Pre-restore rollback copy completed | | | |
| Rollback copy inventory and SHA-256 verification passed | | | |
| Live-data mirror completed | | | |
| Owner/group/DACL/SACL restoration completed | | | |
| ACL read-back comparison passed | | | |
| Restored file/directory inventory and SHA-256 passed | | | |
| Mandatory audit record persisted | | | |
| IIS app pool returned to expected state | | | |

Capture:
- [ ] Full sanitized restore output and exit status.
- [ ] Restore audit JSONL records.
- [ ] Before/after file inventory and hash comparison.
- [ ] ACL review output, including owner/group and DACL/SACL findings.
- [ ] Rollback-copy location and verification output.
- [ ] Relevant Windows Event Log and IIS logs.
- [ ] Warnings, retries, manual interventions and deviations.

## 6. Application and data verification

Do not return the environment to service or enable endpoint execution until each applicable check passes.

| Check | Expected evidence | Actual evidence / reference | Result |
|---|---|---|---|
| SQLite integrity | PRAGMA quick_check(1) returns ok | [record] | Pending |
| Schema readiness | Application schema/version check passes; /health/ready returns ready if enabled | [record] | Pending |
| Device inventory | Expected device count and identity history are present | [record] | Pending |
| Audit history | Expected audit records are present | [record] | Pending |
| Job history | Expected manual job records and target progress are present | [record] | Pending |
| Package repository | Expected package metadata and content hashes match | [record] | Pending |
| NTFS access | Intended app-pool identity and authorized administrators have required access only | [record] | Pending |
| Windows authentication | Four designated admin test accounts can authenticate, where applicable | [record] | Pending |
| Authorization | Each test account has only its assigned role and API access | [record] | Pending |
| IIS state | Pool is in its expected original state | [record] | Pending |
| Application smoke test | Critical read-only smoke tests pass without relevant errors | [record] | Pending |
| External dependencies | Certificates, services and integrations are present and safely isolated/configured | [record] | Pending |

Record test URLs, test-account roles (never passwords), commands, expected results and actual results in the evidence references. Do not run jobs that send notifications, control devices, or mutate external systems unless specifically authorized and safely isolated.

## 7. Failure, interruption and rollback

Complete this section if any stage fails, times out, is interrupted, or requires manual intervention.

| Field | Record |
|---|---|
| Failure stage and UTC timestamp | [record] |
| Exact sanitized error | [record] |
| Had live-data modification started? | [record] |
| Observed IIS app-pool state | [record] |
| Live-data directory preserved? | [record] |
| Backup and rollback copy preserved? | [record] |
| Audit record persisted? | [record] |
| Recovery action approved by | [record] |
| Recovery action and evidence | [record] |
| Follow-up defect / issue | [record] |

Failure handling:
1. Stop the exercise and do not enable endpoint execution if any hash, database, schema, package or authorization check fails.
2. Before live-data modification, verify whether the script restored the original app-pool state; do not infer this from process exit alone.
3. Once live-data modification begins, treat the app pool as unsafe to restart until data and ACL integrity are independently checked.
4. Preserve the original backup, partial restore output, rollback copy and audit records.
5. Restore the pre-restore copy only under a separately approved recovery action; a file rollback is not complete unless ACLs and application-level state are also validated.
6. Record the failing command, timestamp, sanitized error and affected path/table without secrets.

The automated CI interruption test covers a child-process termination at the pre-mutation boundary only. This worksheet does not establish power-loss safety or process-termination safety during/after the destructive mirror; those require separately designed and approved tests.

## 8. Result, exceptions and sign-off

**Overall result:** Not started / Pass / Pass with exceptions / Fail / Aborted

| Role | Name / ticket reference | Decision / comments | Date (UTC) |
|---|---|---|---|
| Exercise operator | [record] | [record] | [record] |
| Infrastructure / Windows reviewer | [record] | [record] | [record] |
| Application owner | [record] | [record] | [record] |
| Security reviewer | [record] | [record] | [record] |
| Change approver | [record] | [record] | [record] |

| Finding | Severity | Owner | Due date | Tracking reference |
|---|---|---|---|---|
| [record] | [record] | [record] | [record] | [record] |

Before production approval:
- [ ] All critical checks passed and evidence is retained in the approved system.
- [ ] Exceptions are resolved or explicitly risk-accepted by the authorized owner.
- [ ] Backup encryption, off-host/immutable copy, retention and access controls meet policy.
- [ ] Database and external-writer consistency assumptions are documented.
- [ ] RPO/RTO have been measured and accepted.
- [ ] Production change plan, communications and rollback authority are approved.
- [ ] Independent reviewer has signed off.

A successful isolated drill is necessary evidence, but it does not by itself authorize production deployment. Repeat the drill after material changes to schema, package storage layout, backup tooling or hosting architecture.

**Final approval reference:** [record]

**Protected evidence package location:** [record]
