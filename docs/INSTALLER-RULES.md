# Installer decision rules

PatchBolt's application layer contains pure decision rules ported from the desktop installer workflow. These rules do not launch installers or contact endpoints.

- Installer exit code 1618 (another installation is running) can be retried at most twice, with a 60-second delay, unless a stop request is active.
- Exit codes 0 and 2359302 are treated as success/already installed. Exit codes 3010 and 1641 are successful outcomes that require restart handling.
- The two desktop non-applicable codes (-2145124329 and -2146498530) do not block remaining package variants.
- A failure of a required update blocks following updates for that endpoint; a failure of an optional update does not automatically block the remaining queue.
- Multi-file checkpoint handling is selected only for Windows build 26100 or later when an update contains multiple MSU files.

A future worker must still enforce package signature and hash checks, per-endpoint cancellation, child-process ownership, no forced termination of servicing processes, result persistence and post-install verification. These pure rules are not an installer engine and do not authorize deployment.
