# Agentless remote execution design gate

This is a design and acceptance boundary, not evidence that remote execution is implemented. The web application must not expose endpoint identity enrollment, scan, deployment or restart execution until the corresponding transport, authorization, audit, safety, cancellation and cleanup controls are implemented and tested.

## 1. Hosting identity and delegation

- IIS Windows Authentication identifies each operator. PatchBolt application roles are resolved server-side from approved domain-group mappings and remain deny-by-default.
- Do not assume the browser user's credentials are delegated through IIS. The Windows authentication double-hop is not an implicit remote-authentication mechanism.
- Use a dedicated gMSA or similarly managed service identity for endpoint operations, scoped to approved endpoint OUs/groups and the required remote rights only.
- Separate the IIS app-pool identity from the remote execution identity where their permissions differ. Do not use Domain Admin, unconstrained delegation, CredSSP or stored administrator passwords.
- Validate gMSA scope, local rights assignment, Kerberos/SPN requirements, SMB access and Task Scheduler RPC access in the target domain. A successful local build is not deployment evidence.

## 2. Transport and staging design
## 2.1 Transfer and concurrency safeguards

- The PatchBolt server hosts the central package repository and remains the authoritative source of stored, integrity-checked packages. Endpoints must not download vendor packages independently.
- When package transfer and endpoint execution are implemented, provide configurable bandwidth caps and concurrency limits. Use conservative safe defaults and make active transfers, queued targets, and applied limits visible to operators.
- Concurrency controls should support a global ceiling and, where useful for multi-VLAN environments, per-subnet ceilings. Enforce limits server-side; do not rely on browser-side controls.
- These safeguards are approved future implementation requirements, not capabilities of the current queued-job foundation. Do not introduce scheduling or unattended deployment as part of this work.


- No persistent endpoint agent or service. Each operation uses a generated job ID, isolated short-lived directory and uniquely named one-shot scheduled task.
- **Provisional web staging path:** `C:\\ProgramData\\PatchBolt\\Jobs\\pk-{jobId}`, staged through the administrative share for the C: volume. The task action must reference only the exact generated script under this directory.
- The transport must create the PatchBolt-owned parent with inheritance disabled and explicit Administrators/SYSTEM full-control ACLs, then create an isolated per-job child and exact owner manifest. Do not rely on the default ACL inherited from ProgramData.
- If the target security baseline disables the required administrative share or the transport cannot establish and verify the required ACL, fail closed. Do not silently fall back to ADMIN$, the Windows directory or another staging location.
- The staging choice is provisional until validated on supported Windows Server and Windows 10/11 builds with the actual service identity, SMB policy, Task Scheduler access, ACL inheritance, EDR/XDR telemetry and concurrent-job behavior.
- Use structured, versioned JSON result and progress contracts. Server-side job state is authoritative; endpoint output is untrusted input and must be bounded and validated.
- Operator cancellation sends a stop signal checked between safe operation boundaries. Do not claim an in-flight installer has stopped unless task/process state and the operation result confirm it. Never forcibly terminate an installer merely because the web request or worker timed out.
- Always attempt task and directory cleanup and verify residual artifacts. A cleanup failure is an operational failure requiring follow-up; retain files whenever task absence or ownership is uncertain.

## 3. Identity and target safety

- Re-query the exact AD computer object before sensitive actions. Reject missing, disabled, ambiguous or changed directory identities.
- AD objectGUID proves directory-object association only. Independently collect endpoint identity through a read-only remote probe and bind the result to the current AD GUID.
- Validate WMI `Win32_ComputerSystemProduct.UUID`; reject empty, all-zero, all-F and known dummy OEM UUIDs. Keep registry MachineGuid as separately labelled weaker evidence; MachineGuid alone is not hardware identity proof.
- Compare current AD GUID and endpoint hardware identity with the approved baseline. Missing, stale, mismatched or invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must not silently inherit the previous baseline or scan history. Preserve prior identity/report lineage and require explicit Administrator retirement and re-enrollment.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## 4. Implemented application foundations (not remote execution)

- The application defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible read-only payload. The payload reads computer name/domain, hardware UUID and registry MachineGuid; it does not write endpoint files, registry values, services, tasks or policy.
- A bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. Hardware UUID and MachineGuid remain separate; stale observations older than five minutes and future observations beyond two minutes are rejected.
- A fresh exact-name AD reader filters for computer accounts, rejects disabled or ambiguous results and returns server-sourced objectGUID and domain.
- Enrollment and verification orchestration re-check current AD and imported inventory identity before and after the probe contract. Enrollment requires a valid hardware UUID; a MachineGuid-only observation is insufficient. These paths are unit-tested with fakes.
- Pure remote-job ownership rules validate generated job IDs, supported operation names, exact task registration markers, generated directory names and exact owner manifests. Directory deletion is authorized only after positive confirmation that the matching owned task is absent.
- These foundations are not operational endpoint verification. The actual SMB/Task Scheduler transport, authenticated Administrator-only enrollment/approval API, gMSA integration, Windows integration tests and verified cleanup worker are not implemented. Do not register a fake/no-op probe or expose an enrollment endpoint.

## 5. Desktop source audit and migration constraints

The desktop source was inspected directly; its design note is not treated as implementation evidence.

- The current desktop runner connects to `\\host\\ADMIN$` and stages jobs under `C:\\Windows\\PatchBolt\\pk-{id}`. Its `docs/REMOTE.md` instead proposes `%TEMP%\\pk-{guid}` and explicitly labels that path as a design target. This discrepancy is why the web platform has a separate provisional staging decision above.
- The desktop runner creates a PatchBolt parent with an explicit Administrators/SYSTEM ACL, holds a per-host lock, registers tasks in a dedicated PatchBolt Task Scheduler folder, and checks generated task names plus an exact registration marker.
- The desktop runner launches PowerShell with a per-process `-ExecutionPolicy Bypass` argument. This is not a persistent policy change, but its use, process ancestry and telemetry require explicit EDR/XDR review. No broad security exclusions are acceptable.
- The desktop `CollectAndClean(..., jobDir: null, ...)` path can remove every child directory and file under the shared PatchBolt base directory (except its lock file), rather than limiting deletion to generated job folders. The web port must never reproduce this broad sweep.
- Web cleanup must delete only the exact generated job directory whose job ID and owner manifest match, and only after positively confirming the corresponding owned task is absent. Remove a shared parent only when it is empty. Retain and report unknown files, folders and tasks.
- Preserve the desktop distinction between a stop request, confirmed task completion and an installer that may still be running. Preserve strict task ownership and verified cleanup; do not port broad or ambiguous cleanup behavior.

## 6. Required Windows and security acceptance tests

Before enabling any remote endpoint operation, validate on the actual target Windows Server/IIS build and representative Windows 10/11 endpoints:

- gMSA authentication, Kerberos/SPN behavior, approved OU/group scope, SMB administrative-share access and remote Task Scheduler RPC access.
- Staging-root and per-job ACLs, inheritance protection, SYSTEM task access, path quoting and rejection of path traversal or unexpected reparse points.
- Concurrent jobs against one endpoint, cross-host concurrency, lock recovery, duplicate task names and pre-existing unknown/legacy tasks.
- Cancellation before task start, cancellation during a scan, cancellation during an installer, timeout, endpoint/network loss and web-worker/process termination.
- Exact task ownership validation, task-absence confirmation, owner-manifest validation, cleanup of only the matching job directory, residual-artifact reporting and retention of unknown files.
- Identity mismatch, hostname reuse, changed AD objectGUID, invalid hardware UUID, stale observations and server/DC role protection.
- Audit evidence for every actor and state transition, including denied authorization, identity refusal, stop requests, uncertain outcomes and cleanup failures.
- EDR/XDR review of SMB, RPC, Task Scheduler, PowerShell, file writes, process execution and telemetry. No broad exclusions.

## 7. Execution boundaries

- Manual scan and manual deployment remain separate operator actions. A queued job records intent; it does not prove endpoint execution.
- A manual scan workflow must include identity verification, reachability, per-target locking, read-only policy/service indicators, online Windows Update Agent scan, offline wsusscn2.cab scan, catalog-age warning, atomic result persistence, progress, cancellation, audit and verified cleanup.
- Deployment additionally requires explicit update selection, package provenance/signature/hash checks, pending-reboot, power, service, active-servicing and disk-space preflight, server protection, pilot gate, install ordering, failure brake, approval and outcome persistence.
- Restart and post-restart verification are separate explicit operator actions. No automatic server restart, scheduling or unattended deployment is in scope.
- Do not implement or enable remote transport until the staging design has passed target Windows validation and the ownership, cancellation, identity and cleanup tests above are complete.
- Automation remains prohibited until every manual workflow and all production acceptance gates pass and the owner explicitly authorizes it.
