# Endpoint preflight policy

The application layer contains pure, UI-independent deployment preflight rules ported from the desktop PatchBolt checks. These rules evaluate facts supplied by a future trusted endpoint collector; they do not contact endpoints, inspect remote services, or perform deployment.

## Required evidence

- Endpoint role must be positively identified as a workstation. Member servers, domain controllers and unknown roles are blocked by default.
- Pending reboot is a skip condition. The endpoint must be restarted and rechecked before deployment.
- Battery power is a skip condition. PatchBolt must not change power settings.
- Required Windows Update services (`wuauserv`, `BITS`, `cryptsvc`) being disabled is a hard block. PatchBolt reports the condition; it never enables services or changes policy.
- Active servicing processes (including `TiWorker`, `TrustedInstaller` and `msiexec`) cause a skip, not an installation failure.
- Required free system-drive space is three times the selected package bytes plus 2 GiB. Arithmetic overflow and invalid capacity data fail closed.

The rule evaluator returns Ready, Skipped or Blocked with a stable reason code. A future worker must persist these decisions per endpoint and audit them. No endpoint operation is authorized by a Ready result alone: independent endpoint identity verification, authenticated remote execution, server-role checks, job ownership, cancellation and verified cleanup remain mandatory.

## Desktop source reviewed

The initial fact model and thresholds follow the desktop project's `Scripts/check.ps1` and `Remote/RemoteJobs.Deploy.cs`. The desktop code reports disabled services without changing them, skips battery/pending-reboot/busy endpoints, protects server roles, and applies the package-size disk-space formula. This web rule module preserves those decision semantics without copying PowerShell transport or execution code into the web host.
