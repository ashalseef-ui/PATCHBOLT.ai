# Production readiness register

This register is separate from the implementation roadmap. A feature can be implemented and unit-tested without being production-ready. Production readiness is awarded only when the complete acceptance evidence for a gate exists in the intended Windows Server/IIS and Active Directory environment.

## Current score

- **Production acceptance gates passed: 0 / 8 (0%).**
- **Partially implemented gates: 5 / 8.**
- **Not passed does not mean no work exists:** it means the complete production acceptance evidence is not yet available.
- Roadmap checklist progress is reported separately and must never be substituted for this score.
- Recalculate only when a gate changes status to Passed with evidence recorded below.

## Gate status

| Gate | Status | Evidence required to pass |
|---|---|---|
| 1. Foundation and identity access | Partial | Windows Server/IIS deployment, HTTPS/TLS, Windows Authentication, real nested domain-group role integration, deny-by-default verification, four-admin access and session/security review. |
| 2. Endpoint identity and trust | Partial | Persisted, approved hardware UUID baseline; fresh exact-name AD re-query; independent read-only endpoint probe; AD GUID + hardware UUID binding; mismatch/reuse/enrollment tests; target Windows integration evidence. AD objectGUID alone is insufficient. |
| 3. Manual scan | Not started | Online/offline scan execution; worker ownership; identity re-check immediately before remote contact; per-target locks; progress and cancellation; Windows integration tests; verified task/directory cleanup; atomic scan persistence and audit. |
| 4. Package trust and repository | Partial | Microsoft and third-party Authenticode verification, trusted publisher policy, provenance checks, MSI signature validation where applicable, tamper tests and production storage ACL review. |
| 5. Manual deployment | Not started | Explicit target/update selection; server-enforced approval and pilot gate; live preflight facts; protected server/DC handling; install sequencing; failure brake; cancellation semantics; outcome persistence and remote cleanup tests. |
| 6. Restart and verification | Partial | Separate operator-authorized restart workflow; actual reboot detection; post-restart scan; boot-time and update reconciliation; no automatic server restart; end-to-end Windows tests. |
| 7. Operations, recovery and security | Partial | Target-host backup/restore drill; encrypted and off-host backups; retention and recovery objectives; database/package/NTFS ACL review; audit protection/forwarding; EDR/XDR approval; VLAN firewall matrix and operational runbooks. |
| 8. Operational acceptance | Not started | Desktop-parity evidence; four-admin acceptance on separate PCs; pilot sign-off; failure/recovery exercises; support ownership and production change approval. |

## Evidence rules

- Unit tests and CI are necessary but do not prove Windows/IIS, AD, SMB, Task Scheduler, gMSA, endpoint identity, EDR/XDR or recovery behaviour in the target environment.
- A document or checklist is not evidence that a control has been exercised.
- Each passed gate must link to test runs, configuration evidence, review records or signed operational acceptance. Do not store secrets, credentials, real domain identifiers or sensitive host details in this repository.
- A failed or missing prerequisite keeps the gate Partial or Not started. No averaging partial work into a passed gate.
- Endpoint scan/deployment/restart execution remains disabled until its corresponding safety gates are implemented and tested.
- Automation remains prohibited until all manual workflows and all eight production gates pass, and the owner explicitly authorizes it.

## Current verified evidence

- GitHub Actions passed for commit `7ce33170982cb1b3148275ba5d6db15ca2c578e0`, including the regression test for transactional inventory identity validation.
- GitHub Actions passed for commit `42e68e5b1092210829c0a7381309ce023ecb5110`: build succeeded and all 286 tests passed, including baseline persistence, placeholder rejection, inventory association and explicit retirement/re-enrollment.
- GitHub Actions passed for commit `390ba999a59ef26ca68878644cdfdfe7b32957a2`: build succeeded and all 292 tests passed, including read-only probe payload constraints, bounded JSON parsing, separate hardware/MachineGuid evidence and server-sourced AD identity assessment.
- GitHub Actions passed for commit `7acb0717783705ea96b5db0c79e9edd46f6a137f`: build succeeded and all 293 tests passed, including rejection of stale and implausibly future-dated identity observations.
- GitHub Actions passed for commit `a8e10e596ae8868a1a04bdbb83bf908f83c3a104`: build succeeded and all 306 tests passed, including current AD/inventory binding before enrollment and the explicit hardware-only enrollment path.
- GitHub Actions passed for commit `5e97a955632bfc2d783b06a1bfbe255f35f08af9`: build succeeded and all 307 tests passed, including post-probe AD/inventory revalidation to discard observations if identity changes during verification.
- GitHub Actions passed for commit `5604c17e7f880519b5d3480cca3517fc4e6d374b`: build succeeded and all 311 tests passed, including strict remote task operation allowlisting, exact registration-marker matching, generated directory ownership manifests and refusal to authorize cleanup while an owned task may remain.
- The queue API revalidates the expected AD object GUID and identity status inside the SQLite transaction that creates the job and endpoint locks.
- The queue records intent only; it does not contact endpoints.
- Existing hardware UUID comparison rules are unit-tested. Schema version 8 persists approved hardware UUID baselines, optional separately labelled MachineGuid, approver identity/time and retirement history. Approval persistence is bound transactionally to the current imported AD inventory identity and rejects placeholder UUIDs. A fixed read-only PowerShell probe payload, bounded JSON parser, stale/future observation rejection and assessment rules are implemented and tested; AD objectGUID remains server-sourced. A fresh exact-name AD reader and verification orchestrator now re-query the enabled computer object, compare its current objectGUID to the approved baseline, and only then invoke the endpoint probe contract. The orchestrator is unit-tested with fakes; the real SMB/Task Scheduler transport, target Windows integration, live AD re-query during enrollment, authenticated approval API and end-to-end endpoint verification remain outstanding.
- GitHub Actions passed for commit `7d8ebd15ce13f2afa2e8aa25f56476618fb02435`: build succeeded and all 317 tests passed. This includes factory-only construction and read-only property checks for the immutable remote execution plan. The plan remains a contract only; no SMB/Task Scheduler transport or endpoint execution was enabled.- GitHub Actions passed for commits `aafcfe584d753a6c1135a29fb7bb298e43b7f8c6`, `1ed9e416a4bf9fb96c17e6d81f5a08a97e9c7b72` and `8536e9ea29a99179c99eb94c3d05d06520f43f4b` (runs [52902444646](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52902444646), [52902452621](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52902452621) and [52902476383](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52902476383)). These runs passed the repository CI checks for root-safe backup/restore path overlap handling and backup reparse-point rejection; they do not constitute a Windows Server restore drill.
- No target Windows Server/IIS restore drill, production EDR/XDR review or four-admin acceptance has been recorded.

## Update log

- 2026-12-30: Initial evidence-based production-readiness register created. Score: 0/8 gates passed. This is a conservative acceptance score, not a claim that the platform has no implemented foundation.
- 2026-12-30: Endpoint identity gate advanced: approved hardware-baseline persistence and CI tests added. Gate remains Partial because the independent remote probe, fresh AD re-query and authenticated approval workflow are not implemented.
- 2026-12-30: Added a fixed read-only PowerShell identity payload and strict parser/assessment tests. Gate remains Partial: no remote execution transport or target Windows integration test exists.
- 2026-12-30: Added a five-minute maximum observation age and two-minute future clock-skew allowance; stale or implausibly future observations fail closed.
- 2026-12-30: Added exact-name, enabled-computer AD re-query and a fail-closed verification orchestrator. It checks the current AD objectGUID against the approved baseline before any endpoint probe call; fake-driven unit tests cover mismatch, missing enrollment, missing AD object and hostname mismatch. CI passed on commit `f4b21aeca4934b69865dfc5b5fde965c93765e87` with 299 tests. Gate remains Partial because the real remote transport and Windows/AD integration acceptance do not exist.

- GitHub Actions passed for commit `fe713f9678a6470760d142ab614c71b5af46876b` (run [52895092263](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52895092263)): Windows CI completed JavaScript and PowerShell syntax checks, .NET build with 0 warnings and 0 errors, and all 317 tests passed. The tests include exact Task Scheduler folder ownership: only the generated task under `\\PatchBolt` with the exact marker and generated name is considered owned; root-folder and unrelated-folder tasks are rejected. This is rule-level CI evidence, not proof of remote Task Scheduler behavior on a target endpoint.
- The immutable remote execution plan remains factory-validated and read-only. The newly verified folder ownership rule further narrows cleanup authorization. No SMB/Task Scheduler transport was enabled, and no endpoint was contacted by this CI run.

## Production-readiness execution queue

Work proceeds in parallel with the implementation roadmap, but gate scores change only after the evidence rules above are met.

1. **Gate 1 — host and access acceptance pack:** review the actual IIS hosting configuration, HTTPS binding and certificate chain, Windows Authentication/anonymous route boundaries, protected role mappings, app-pool identity ACLs, database/package path separation and four individual admin sign-ins. Capture sanitized configuration and test evidence; do not commit domain names, account names, certificates or host details.
2. **Gate 7 — recovery and security evidence:** validate backup destination isolation, encryption and retention ownership; run a controlled restore drill on the target Windows Server/IIS build; verify database/package hashes, filesystem ACLs, application readiness and rollback behavior. Record measured recovery time and data-loss window rather than inventing objectives.
3. **Gate 2 — endpoint trust:** complete the real gMSA/SMB/Task Scheduler/EDR transport validation and independent hardware-identity probe before exposing enrollment or scan execution. The current provisional staging path is not approved for production.
4. **Gates 3–6 — manual operations:** implement and test manual scan, trusted package verification, manual deployment and separate restart/reconciliation in that order. Keep each operation disabled until its own safety and acceptance evidence is complete.
5. **Gate 8 — operational acceptance:** conduct four-admin role and workflow acceptance, pilot/failure/recovery exercises, desktop-parity review and formal change approval. Automation remains last and requires separate explicit authorization.

The next engineering work is to prepare and validate the host-side acceptance evidence without weakening the endpoint execution boundary. Target-environment tests require access to the intended Windows Server/IIS and AD environment; they cannot be substituted by GitHub CI.

- GitHub Actions passed for commits `47f408457f4722735ccae617622ac5d09299ac4a` and `9879bc7c8a51bbc3e85d5d7709f37c9d8b1a3b7f` (runs [52907544509](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52907544509) and [52907549409](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52907549409)). CI validates PowerShell syntax and the root-level reparse-point rejection checks for backup and restore paths; this is not a target Windows Server restore drill.
- GitHub Actions passed for run [52907557242](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52907557242) on the runbook clarification commit `e1111bd138dba1c8c2b7d6970f5e3fa557d389d8`.
- GitHub Actions passed for the backup/restore ancestor-path hardening commits: backup script commit `3618368cad06d417b2c691297c8486c9d9123783` (run [52909350566](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52909350566)) and restore script commit `5f85f6588f1ee907558cf5f945312e7af573bb97` (run [52909358906](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52909358906)). Windows CI completed PowerShell syntax checks, .NET build and tests successfully. These checks do not replace the target Windows Server/IIS restore drill.

- GitHub Actions passed for backup/restore ancestor reparse-point hardening on commits `3618368cad06d417b2c691297c8486c9d9123783` and `5f85f6588f1ee907558cf5f945312e7af573bb97` (runs [52909350566](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52909350566) and [52909358906](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52909358906)). The shared path-safety module and executable Windows junction/path-boundary tests passed in run [52909887345](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52909887345). These are CI checks only; they do not replace an IIS backup/restore drill on the target host.
- GitHub Actions passed for commit `bcafafecb83c01b95844a166c6a5eccd5037e86e` (run [52913295448](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52913295448)): restore now preflights the backup tree and existing restore destination for reparse points before reading the manifest or beginning restore. The subsequent run [52913310015](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52913310015) also passed. These checks reduce link/junction redirection risk but do not eliminate filesystem race conditions or prove ACL preservation; the restore drill and ACL re-provisioning remain required.

- GitHub Actions passed for package-storage reparse-point hardening and its Windows junction-swap regression test: implementation commit `a2e499784d8b3a5ac51879bf6dc0e6109dee0a20` (run [52914554353](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52914554353)), test-literal correction commit `6d0625d24b5a787a25268e4b9e1f7e19dbb2c123` (run [52914565978](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52914565978)) and package storage documentation commit `bd834043bd77ffa1e620b554dad11485e96849b2` (run [52914577398](https://github.com/ashalseef-ui/PATCHBOLT.ai/actions/runs/52914577398)). Each run completed successfully with JavaScript syntax, PowerShell syntax, Windows path-safety tests, .NET build and .NET test steps successful. The junction-swap test verifies that a replaced content directory is rejected by the integrity check. These checks are defense in depth and do not eliminate filesystem TOCTOU races; restrictive NTFS ACLs and target-host validation remain mandatory. No Authenticode verifier or package deployment approval has been enabled by this work.
- 2026-12-31: Initial Windows embedded Authenticode verifier boundary added for EXE/MSI/MSP with server-side hash-before/after checks, WinVerifyTrust whole-chain revocation request and fail-closed CAB/MSU handling. Subsequent review removed signer certificate attribution because the extracted certificate was not proven to match the exact signature selected by the native trust provider, especially for multi-signed artifacts. Signer identity is now withheld; publisher allowlist application, persisted verification evidence, controlled Windows signature tests and deployment re-verification remain incomplete. CI passed for the native state-cleanup hardening; latest signer-withholding and documentation runs are pending. Package trust gate remains Partial; no packages are approved.
