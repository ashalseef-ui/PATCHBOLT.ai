# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- The infrastructure layer now has a fresh exact-name AD reader that filters for a computer account, rejects disabled or ambiguous results, and returns the server-sourced objectGUID and domain from the distinguished name.
- The application verification orchestrator re-queries AD, compares the current objectGUID with the approved baseline, and refuses endpoint contact on missing, changed or mismatched directory identity. Only after this check does it call the probe abstraction.
- The orchestrator and ordering/fail-closed branches are unit-tested with fakes. Before a probe, both current AD identity and the exact imported inventory objectGUID/identity status must agree. Verification re-queries AD and inventory after the probe and discards the result if either changed. The enrollment use case similarly checks inventory before probing, requires a real hardware UUID (MachineGuid alone is rejected), re-queries AD and inventory after probing, and only then calls baseline persistence. The actual probe transport, Windows LDAP/SMB/Task Scheduler integration, authenticated Administrator-only enrollment/approval API and verified cleanup are still not implemented.
- Do not register a fake/no-op probe or expose an enrollment endpoint until the real transport and cleanup tests exist.

## Desktop remote-runner source audit before web transport port

The desktop implementation was inspected rather than treating its design note as the implementation:

- `RemoteJobs.Runner.cs` connects to `ADMIN# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- No remote transport, task staging, gMSA integration, cleanup worker or endpoint call is implemented by this contract. Do not register a fake/no-op transport or expose an enrollment endpoint until the real transport and cleanup tests exist.

 using `WNetAddConnection2` and connects to the remote Task Scheduler service through COM.
- It creates a `PatchBolt` task folder and uses a generated task name plus an exact registration-description ownership marker. Only tasks matching both are considered PatchBolt-owned.
- The current code stages `PatchBolt\\pk-{id}` through `ADMIN# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- No remote transport, task staging, gMSA integration, cleanup worker or endpoint call is implemented by this contract. Do not register a fake/no-op transport or expose an enrollment endpoint until the real transport and cleanup tests exist.

, which maps to `C:\\Windows\\PatchBolt\\pk-{id}`. However, the desktop `docs/REMOTE.md` describes `%TEMP%\\pk-{guid}`. This source/documentation discrepancy must be resolved before implementing the web transport; do not silently assume either path.
- The task runs PowerShell as SYSTEM with `-ExecutionPolicy Bypass`. This is a per-process launch argument, not a persistent policy change, but its use and telemetry must be explicitly reviewed with the EDR/XDR team. No broad exclusions are acceptable.
- The desktop runner distinguishes a stop request from confirmed task completion and avoids killing an in-flight installer. Its strict task ownership checks and cleanup verification must be preserved.
- The desktop helper `Get-HardwareId` falls back from WMI UUID to MachineGuid as a single returned string. The web identity model intentionally separates those evidence types so MachineGuid cannot silently become hardware proof.

### Staging-path source-of-truth review

The desktop repository contains a proposal/implementation discrepancy, now traced to the source:

- `RemoteJobs.Runner.cs` is the current implementation: it connects to `ADMIN# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- The infrastructure layer now has a fresh exact-name AD reader that filters for a computer account, rejects disabled or ambiguous results, and returns the server-sourced objectGUID and domain from the distinguished name.
- The application verification orchestrator re-queries AD, compares the current objectGUID with the approved baseline, and refuses endpoint contact on missing, changed or mismatched directory identity. Only after this check does it call the probe abstraction.
- The orchestrator and ordering/fail-closed branches are unit-tested with fakes. The actual probe transport, Windows LDAP/SMB/Task Scheduler integration, authenticated enrollment/approval API and verified cleanup are still not implemented.
- Do not register a fake/no-op probe or expose an enrollment endpoint until the real transport and cleanup tests exist.

## Desktop remote-runner source audit before web transport port

The desktop implementation was inspected rather than treating its design note as the implementation:

- `RemoteJobs.Runner.cs` connects to `ADMIN# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- No remote transport, task staging, gMSA integration, cleanup worker or endpoint call is implemented by this contract. Do not register a fake/no-op transport or expose an enrollment endpoint until the real transport and cleanup tests exist.

 using `WNetAddConnection2` and connects to the remote Task Scheduler service through COM.
- It creates a `PatchBolt` task folder and uses a generated task name plus an exact registration-description ownership marker. Only tasks matching both are considered PatchBolt-owned.
- The current code stages `PatchBolt\\pk-{id}` through `ADMIN# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- No remote transport, task staging, gMSA integration, cleanup worker or endpoint call is implemented by this contract. Do not register a fake/no-op transport or expose an enrollment endpoint until the real transport and cleanup tests exist.

, which maps to `C:\\Windows\\PatchBolt\\pk-{id}`. However, the desktop `docs/REMOTE.md` describes `%TEMP%\\pk-{guid}`. This source/documentation discrepancy must be resolved before implementing the web transport; do not silently assume either path.
- The task runs PowerShell as SYSTEM with `-ExecutionPolicy Bypass`. This is a per-process launch argument, not a persistent policy change, but its use and telemetry must be explicitly reviewed with the EDR/XDR team. No broad exclusions are acceptable.
, creates `PatchBolt` below that share, then stages each job in `pk-{id}`. That maps to `%SystemRoot%\\PatchBolt\\pk-{id}`.
- `docs/REMOTE.md` explicitly labels itself a design target, not current behavior, and proposes `%TEMP%\\pk-{guid}`. It must not be mistaken for the path used by the current runner.
- **Web staging-path decision (provisional, pending target-host validation):** use a dedicated per-job directory under `C:\\ProgramData\\PatchBolt\\Jobs\\pk-{jobId}`, staged through the administrative share for the C: volume. Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- The infrastructure layer now has a fresh exact-name AD reader that filters for a computer account, rejects disabled or ambiguous results, and returns the server-sourced objectGUID and domain from the distinguished name.
- The application verification orchestrator re-queries AD, compares the current objectGUID with the approved baseline, and refuses endpoint contact on missing, changed or mismatched directory identity. Only after this check does it call the probe abstraction.
- The orchestrator and ordering/fail-closed branches are unit-tested with fakes. Before a probe, both current AD identity and the exact imported inventory objectGUID/identity status must agree. Verification re-queries AD and inventory after the probe and discards the result if either changed. The enrollment use case similarly checks inventory before probing, requires a real hardware UUID (MachineGuid alone is rejected), re-queries AD and inventory after probing, and only then calls baseline persistence. The actual probe transport, Windows LDAP/SMB/Task Scheduler integration, authenticated Administrator-only enrollment/approval API and verified cleanup are still not implemented.
- Do not register a fake/no-op probe or expose an enrollment endpoint until the real transport and cleanup tests exist.

## Desktop remote-runner source audit before web transport port

The desktop implementation was inspected rather than treating its design note as the implementation:

- `RemoteJobs.Runner.cs` connects to `ADMIN# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- No remote transport, task staging, gMSA integration, cleanup worker or endpoint call is implemented by this contract. Do not register a fake/no-op transport or expose an enrollment endpoint until the real transport and cleanup tests exist.

 using `WNetAddConnection2` and connects to the remote Task Scheduler service through COM.
- It creates a `PatchBolt` task folder and uses a generated task name plus an exact registration-description ownership marker. Only tasks matching both are considered PatchBolt-owned.
- The current code stages `PatchBolt\\pk-{id}` through `ADMIN# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- No remote transport, task staging, gMSA integration, cleanup worker or endpoint call is implemented by this contract. Do not register a fake/no-op transport or expose an enrollment endpoint until the real transport and cleanup tests exist.

, which maps to `C:\\Windows\\PatchBolt\\pk-{id}`. However, the desktop `docs/REMOTE.md` describes `%TEMP%\\pk-{guid}`. This source/documentation discrepancy must be resolved before implementing the web transport; do not silently assume either path.
- The task runs PowerShell as SYSTEM with `-ExecutionPolicy Bypass`. This is a per-process launch argument, not a persistent policy change, but its use and telemetry must be explicitly reviewed with the EDR/XDR team. No broad exclusions are acceptable.
- The desktop runner distinguishes a stop request from confirmed task completion and avoids killing an in-flight installer. Its strict task ownership checks and cleanup verification must be preserved.
- The desktop helper `Get-HardwareId` falls back from WMI UUID to MachineGuid as a single returned string. The web identity model intentionally separates those evidence types so MachineGuid cannot silently become hardware proof.

### Staging-path source-of-truth review

The desktop repository contains a proposal/implementation discrepancy, now traced to the source:

- `RemoteJobs.Runner.cs` is the current implementation: it connects to `ADMIN# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- The infrastructure layer now has a fresh exact-name AD reader that filters for a computer account, rejects disabled or ambiguous results, and returns the server-sourced objectGUID and domain from the distinguished name.
- The application verification orchestrator re-queries AD, compares the current objectGUID with the approved baseline, and refuses endpoint contact on missing, changed or mismatched directory identity. Only after this check does it call the probe abstraction.
- The orchestrator and ordering/fail-closed branches are unit-tested with fakes. The actual probe transport, Windows LDAP/SMB/Task Scheduler integration, authenticated enrollment/approval API and verified cleanup are still not implemented.
- Do not register a fake/no-op probe or expose an enrollment endpoint until the real transport and cleanup tests exist.

## Desktop remote-runner source audit before web transport port

The desktop implementation was inspected rather than treating its design note as the implementation:

- `RemoteJobs.Runner.cs` connects to `ADMIN# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- No remote transport, task staging, gMSA integration, cleanup worker or endpoint call is implemented by this contract. Do not register a fake/no-op transport or expose an enrollment endpoint until the real transport and cleanup tests exist.

 using `WNetAddConnection2` and connects to the remote Task Scheduler service through COM.
- It creates a `PatchBolt` task folder and uses a generated task name plus an exact registration-description ownership marker. Only tasks matching both are considered PatchBolt-owned.
- The current code stages `PatchBolt\\pk-{id}` through `ADMIN# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- No remote transport, task staging, gMSA integration, cleanup worker or endpoint call is implemented by this contract. Do not register a fake/no-op transport or expose an enrollment endpoint until the real transport and cleanup tests exist.

, which maps to `C:\\Windows\\PatchBolt\\pk-{id}`. However, the desktop `docs/REMOTE.md` describes `%TEMP%\\pk-{guid}`. This source/documentation discrepancy must be resolved before implementing the web transport; do not silently assume either path.
- The task runs PowerShell as SYSTEM with `-ExecutionPolicy Bypass`. This is a per-process launch argument, not a persistent policy change, but its use and telemetry must be explicitly reviewed with the EDR/XDR team. No broad exclusions are acceptable.
, creates `PatchBolt` below that share, then stages each job in `pk-{id}`. That maps to `%SystemRoot%\\PatchBolt\\pk-{id}`.
- `docs/REMOTE.md` explicitly labels itself a design target, not current behavior, and proposes `%TEMP%\\pk-{guid}`. It must not be mistaken for the path used by the current runner.
 share. This is intentionally outside `%SystemRoot%`, unlike the current desktop implementation. The remote task must execute only the exact generated script path under this root. The transport must create the PatchBolt-owned parent with inheritance disabled and explicit Administrators/SYSTEM full-control ACLs, then create an isolated per-job child and exact owner manifest. Do not use the broad/default ACLs inherited from ProgramData. If the target's security baseline disables `C# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- The infrastructure layer now has a fresh exact-name AD reader that filters for a computer account, rejects disabled or ambiguous results, and returns the server-sourced objectGUID and domain from the distinguished name.
- The application verification orchestrator re-queries AD, compares the current objectGUID with the approved baseline, and refuses endpoint contact on missing, changed or mismatched directory identity. Only after this check does it call the probe abstraction.
- The orchestrator and ordering/fail-closed branches are unit-tested with fakes. Before a probe, both current AD identity and the exact imported inventory objectGUID/identity status must agree. Verification re-queries AD and inventory after the probe and discards the result if either changed. The enrollment use case similarly checks inventory before probing, requires a real hardware UUID (MachineGuid alone is rejected), re-queries AD and inventory after probing, and only then calls baseline persistence. The actual probe transport, Windows LDAP/SMB/Task Scheduler integration, authenticated Administrator-only enrollment/approval API and verified cleanup are still not implemented.
- Do not register a fake/no-op probe or expose an enrollment endpoint until the real transport and cleanup tests exist.

## Desktop remote-runner source audit before web transport port

The desktop implementation was inspected rather than treating its design note as the implementation:

- `RemoteJobs.Runner.cs` connects to `ADMIN# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- No remote transport, task staging, gMSA integration, cleanup worker or endpoint call is implemented by this contract. Do not register a fake/no-op transport or expose an enrollment endpoint until the real transport and cleanup tests exist.

 using `WNetAddConnection2` and connects to the remote Task Scheduler service through COM.
- It creates a `PatchBolt` task folder and uses a generated task name plus an exact registration-description ownership marker. Only tasks matching both are considered PatchBolt-owned.
- The current code stages `PatchBolt\\pk-{id}` through `ADMIN# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- No remote transport, task staging, gMSA integration, cleanup worker or endpoint call is implemented by this contract. Do not register a fake/no-op transport or expose an enrollment endpoint until the real transport and cleanup tests exist.

, which maps to `C:\\Windows\\PatchBolt\\pk-{id}`. However, the desktop `docs/REMOTE.md` describes `%TEMP%\\pk-{guid}`. This source/documentation discrepancy must be resolved before implementing the web transport; do not silently assume either path.
- The task runs PowerShell as SYSTEM with `-ExecutionPolicy Bypass`. This is a per-process launch argument, not a persistent policy change, but its use and telemetry must be explicitly reviewed with the EDR/XDR team. No broad exclusions are acceptable.
- The desktop runner distinguishes a stop request from confirmed task completion and avoids killing an in-flight installer. Its strict task ownership checks and cleanup verification must be preserved.
- The desktop helper `Get-HardwareId` falls back from WMI UUID to MachineGuid as a single returned string. The web identity model intentionally separates those evidence types so MachineGuid cannot silently become hardware proof.

### Staging-path source-of-truth review

The desktop repository contains a proposal/implementation discrepancy, now traced to the source:

- `RemoteJobs.Runner.cs` is the current implementation: it connects to `ADMIN# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- The infrastructure layer now has a fresh exact-name AD reader that filters for a computer account, rejects disabled or ambiguous results, and returns the server-sourced objectGUID and domain from the distinguished name.
- The application verification orchestrator re-queries AD, compares the current objectGUID with the approved baseline, and refuses endpoint contact on missing, changed or mismatched directory identity. Only after this check does it call the probe abstraction.
- The orchestrator and ordering/fail-closed branches are unit-tested with fakes. The actual probe transport, Windows LDAP/SMB/Task Scheduler integration, authenticated enrollment/approval API and verified cleanup are still not implemented.
- Do not register a fake/no-op probe or expose an enrollment endpoint until the real transport and cleanup tests exist.

## Desktop remote-runner source audit before web transport port

The desktop implementation was inspected rather than treating its design note as the implementation:

- `RemoteJobs.Runner.cs` connects to `ADMIN# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- No remote transport, task staging, gMSA integration, cleanup worker or endpoint call is implemented by this contract. Do not register a fake/no-op transport or expose an enrollment endpoint until the real transport and cleanup tests exist.

 using `WNetAddConnection2` and connects to the remote Task Scheduler service through COM.
- It creates a `PatchBolt` task folder and uses a generated task name plus an exact registration-description ownership marker. Only tasks matching both are considered PatchBolt-owned.
- The current code stages `PatchBolt\\pk-{id}` through `ADMIN# Agentless remote execution design gate

This document is a design boundary, not evidence that remote execution is implemented. The web application must not expose scan or deployment endpoints until the complete design is implemented and tested.

## Hosting identity and delegation

- IIS Windows Authentication identifies each operator and controls PatchBolt application roles.
- Remote endpoint access must not assume that the browser user's credentials are automatically delegated through IIS. The Windows authentication double-hop is not a safe implicit dependency.
- The intended server-side remote execution identity is a dedicated gMSA or similarly managed service identity with narrowly scoped rights on approved endpoint OUs/groups. Do not use Domain Admin, Local System, unconstrained delegation or CredSSP.
- The IIS app-pool identity and remote execution identity must be deliberately separated where their permissions differ. The service identity must not have broad directory write rights.
- The exact gMSA scope, local rights assignment, Kerberos/SPN requirements, and domain delegation configuration require a Windows/AD integration test in the target environment. Do not enable endpoint execution based only on a successful local build.

## Transport and footprint

The desktop reference uses SMB ADMIN$ and Task Scheduler remote management to stage a unique, short-lived job. The web migration may reuse that protocol only after extracting it behind a small, testable adapter.

- No persistent endpoint agent or service.
- One generated job ID, isolated temporary directory, and uniquely named one-shot task per operation.
- Remote job directory ACL restricted to Administrators and SYSTEM; no broad inherited access.
- Explicit ownership marker and generated-name validation before any task cleanup. Never delete an unknown or legacy task.
- Structured JSON result and progress contracts; server-side job state is authoritative.
- Operator cancellation writes a stop signal checked between packages. A cancellation request must not claim an in-flight installer has stopped unless confirmed.
- Always attempt task and directory cleanup and verify residual artifacts. Record cleanup failure as an operational failure requiring follow-up.
- No broad EDR/XDR exclusions. Document process, file, task, SMB and RPC telemetry for security-team review.

## Identity and target safety

- Re-query AD at import and before sensitive actions.
- AD objectGUID is directory identity only. Independently collect endpoint identity using a read-only remote probe.
- Validate the WMI Win32_ComputerSystemProduct UUID; reject empty, all-zero, all-F, and the known dummy OEM UUID. Keep registry MachineGuid fallback separately labelled and do not treat it as hardware UUID.
- Compare current AD GUID and endpoint identity against the recorded baseline. A mismatch or missing/invalid evidence fails closed.
- A hostname reused by a different AD GUID or hardware identity must be refused until an Administrator explicitly retires the previous identity. Preserve the old identity/report lineage; never silently reassign.
- Re-check endpoint ProductType/server role remotely. Domain controllers, member servers and unknown roles are protected by default.
- An IP address without a previously verified hardware identity cannot be used for write-capable operations.

## Read-only endpoint probe contract (transport not implemented)

- The web project now defines an `IEndpointIdentityProbe` contract and a fixed PowerShell 5.1-compatible payload.
- The payload reads computer name/domain, `Win32_ComputerSystemProduct.UUID`, and registry `MachineGuid`; it does not write files, registry values, services, tasks or policy.
- The bounded JSON parser rejects malformed/oversized payloads and unsupported schema versions. It normalizes hardware UUID and MachineGuid separately and rejects known placeholder hardware UUIDs. Assessment also rejects observations older than five minutes or more than two minutes in the future.
- The endpoint never supplies AD objectGUID. The assessment API requires the current AD objectGUID as a separate server-supplied value.
- No remote transport, task staging, gMSA integration, cleanup worker or endpoint call is implemented by this contract. Do not register a fake/no-op transport or expose an enrollment endpoint until the real transport and cleanup tests exist.

, which maps to `C:\\Windows\\PatchBolt\\pk-{id}`. However, the desktop `docs/REMOTE.md` describes `%TEMP%\\pk-{guid}`. This source/documentation discrepancy must be resolved before implementing the web transport; do not silently assume either path.
- The task runs PowerShell as SYSTEM with `-ExecutionPolicy Bypass`. This is a per-process launch argument, not a persistent policy change, but its use and telemetry must be explicitly reviewed with the EDR/XDR team. No broad exclusions are acceptable.
, creates `PatchBolt` below that share, then stages each job in `pk-{id}`. That maps to `%SystemRoot%\\PatchBolt\\pk-{id}`.
- `docs/REMOTE.md` explicitly labels itself a design target, not current behavior, and proposes `%TEMP%\\pk-{guid}`. It must not be mistaken for the path used by the current runner.
 or cannot enforce this ACL, fail closed; do not silently fall back to ADMIN$ or another path.
- This path is a design choice, **not an implemented or validated transport**. Confirm it on supported Windows Server and Windows 10/11 builds with the actual service identity, SMB share policy, Task Scheduler access, ACL inheritance, EDR/XDR telemetry and concurrent-job behavior before enabling endpoint calls.
- A separate cleanup hazard was found in the desktop source: `CollectAndClean(..., jobDir: null, ...)` removes every child directory and file under the shared PatchBolt base directory (except the lock file), rather than limiting deletion to validated generated job folders. The web port must not reproduce this broad sweep. It must delete only the exact generated job directory whose ID and ownership metadata were created by that job, after confirming its owned scheduled task is gone; remove a shared parent only when it is empty. Unknown files, folders and tasks must be retained and reported for operator review.
- Before finalizing transport, test SYSTEM task access, management-service access, ACL inheritance, concurrent-job locking, network loss and cleanup after host-process termination. A persistent endpoint agent or service remains out of scope.

Do not implement or enable remote transport until the staging-path decision has passed target Windows validation and the Windows ownership/cleanup tests are complete.

## Implemented identity-baseline storage foundation (not endpoint verification)

- SQLite schema version 8 stores approved hardware UUID baselines, optional MachineGuid as separately labelled weaker evidence, approver identity/time and retirement lifecycle.
- The repository binds an approval candidate to the current imported inventory hostname + AD objectGUID inside an immediate SQLite transaction; it rejects placeholder UUIDs and prevents multiple current baselines for one hostname or AD objectGUID.
- Re-enrollment requires explicit retirement of the previous baseline and preserves the prior row for history.
- Baseline persistence is separate from verification. There is no authenticated enrollment/approval endpoint or fresh AD query during enrollment. The verification orchestrator can use the current AD reader and probe contract, but no production remote transport exists, so no device can yet be independently verified end-to-end.
- Only a future trusted read-only probe workflow may supply candidate hardware identity values. Never accept browser-supplied UUID values as endpoint evidence.

## Implemented remote-job ownership primitives (transport not implemented)

- The application layer now validates job IDs, allows only explicitly supported operation names, and requires both the exact task registration marker and a generated task-name pattern before a task can be considered PatchBolt-owned.
- A staged job directory must use the generated `pk-{jobId}` name and contain an exact owner manifest that binds the directory to that job ID.
- Directory deletion is authorized by the pure rules only when the owner manifest matches and the caller has positively confirmed the corresponding owned scheduled task is absent.
- Unit tests cover legacy/unknown task names, wrong markers, mismatched directory IDs, invalid operation names and cleanup refusal while a task may still exist.
- These are decision rules only. No SMB connection, Task Scheduler COM client, remote file deletion, stale-job sweeper or endpoint transport has been implemented.

## Job gates

A manual scan workflow must implement: endpoint identity verification, reachability, per-target lock, policy/service indicators (read-only), online Windows Update Agent scan, offline wsusscn2.cab scan, catalog age warning, atomic scan persistence, progress/cancellation, complete audit, and verified cleanup.

Deployment is a separate workflow and additionally requires: explicit update selection, package provenance/signature/hash checks, pending reboot, AC power, service-state, active servicing and disk-space checks, server guard, pilot gate, install order, failure brake, required-update stop semantics, explicit approval, and no automatic server restart.

Restart and post-restart verification remain separate explicit operator actions. No scheduling or unattended automation is in scope.

## Acceptance evidence

Before enabling any remote endpoint operation, attach:
- Windows integration test results for the actual gMSA/IIS/AD topology.
- Network and firewall matrix for the management VLANs.
- EDR/XDR security review with no broad exclusions.
- Tests for concurrent jobs, stale job cleanup ownership, cancellation during execution, network loss, partial result, identity mismatch and residual cleanup.
- Audit evidence for every state transition and actor.
- A pilot test plan and rollback/recovery runbook.

## Manual job state contract

The application layer now defines these job types: OnlineScan, OfflineScan, Deployment, Restart and PostRestartVerification. Legal state transitions are deliberately narrow:

- Queued → Running or Cancelled.
- Running → StopRequested, Done, Incomplete or Failed.
- StopRequested → Done, Incomplete, Failed or Cancelled.
- Done, Incomplete, Failed and Cancelled are terminal.

A stop request is not proof that a remote installer stopped. A running operation may finish and must report its actual outcome. Persistent job records, bounded per-target progress and a transactional one-active-job-per-host lock are implemented as foundations. Worker ownership enforcement, cancellation transport and remote execution remain unimplemented.
