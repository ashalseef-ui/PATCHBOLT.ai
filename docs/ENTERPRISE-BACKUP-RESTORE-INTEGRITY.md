# Enterprise backup and restore integrity

## Scope and recovery contract

PatchBolt backups are accepted only when source and copied inventories match by relative path, file count, directory count, length and SHA-256. Backup format version 2 records a Windows security descriptor (SDDL) for the data root, every directory and every file. Restore validates the complete backup before stopping IIS or modifying the configured data directory, restores the file tree, reapplies recorded security descriptors, reads them back, and verifies the restored file inventory and hashes.

The scripts reuse the existing IIS app-pool, Robocopy workflow and path-safety module. They do not run endpoint jobs or claim that a disaster-recovery drill has occurred.

## Prerequisites

- Run in an elevated Windows PowerShell 5.1 or PowerShell 7 session on the PatchBolt host.
- Install and load the IIS WebAdministration module.
- Ensure the operator has rights to stop/start the named app pool and read/restore required file owner, group, DACL and SACL information. Windows may require backup/restore or security privileges for some descriptors. If Windows denies capture or restoration, the operation fails; it does not silently substitute inherited permissions.
- Use a protected backup volume or approved remote backup destination. Restrict write access to backup data and the audit log. Use storage encryption and organization-approved retention/immutability controls.
- Quiesce external writers not covered by the IIS app-pool stop. A stopped app pool does not automatically stop unrelated services or database maintenance processes.
- Reserve .patchbolt-backup-manifest.json; it is backup metadata and is excluded from the restored application tree.

## Create a backup

Run from an elevated Windows PowerShell 5.1 or PowerShell 7 session:

    .\scripts\Backup-PatchBolt.ps1 -AppPoolName 'PatchBolt' -DataDirectory 'D:\PatchBolt\Data' -BackupRoot 'E:\PatchBolt-Backups'

The script:
1. Validates source and backup paths and rejects path overlap/reparse points.
2. Records whether the IIS pool was running, stops it and waits for Stopped.
3. Captures the stopped source's file/directory inventory, SHA-256 hashes and security descriptors.
4. Copies data with Robocopy. Exit codes 4 and above are rejected; lower codes are still followed by an independent inventory/hash comparison.
5. Writes the versioned JSON manifest using a same-directory temporary file, flush and atomic rename.
6. Restores the app pool to its original running state and appends an audit event.

A backup is not considered successful if a required step, manifest write, audit write or IIS restart fails. Failed partial backup directories are retained for investigation and are never automatically deleted.

## Validate a backup

The restore script performs validation before touching live data. To perform an explicit non-destructive validation, import the integrity module and validate the manifest:

    Import-Module .\scripts\PatchBolt.BackupIntegrity.psm1 -Force
    $backup = (Resolve-Path 'E:\PatchBolt-Backups\PatchBolt-YYYYMMDD-HHMMSS-IDENTIFIER').Path
    $manifest = Get-Content (Join-Path $backup '.patchbolt-backup-manifest.json') -Raw | ConvertFrom-Json
    Assert-PBManifestMatchesTree -Root $backup -Manifest $manifest -VerifyHashes

Validation rejects unsupported/incomplete manifests, summary-count mismatches, empty backups, invalid/duplicate paths, missing or unexpected files/directories, count/length mismatches, malformed hashes, altered file content, malformed SDDL, and incomplete/duplicate security descriptor inventories. The reserved root filename `.patchbolt-backup-manifest.json` is not allowed as application data.

## Restore

Restoration is destructive and requires explicit confirmation:

    .\scripts\Restore-PatchBolt.ps1 -AppPoolName 'PatchBolt' -BackupDirectory 'E:\PatchBolt-Backups\PatchBolt-YYYYMMDD-HHMMSS-IDENTIFIER' -DataDirectory 'D:\PatchBolt\Data' -RollbackRoot 'E:\PatchBolt-Rollback' -ConfirmRestore

Before the app pool is stopped, the backup manifest format and summary counts, unique relative paths, exact file/directory/descriptor inventory, parseability of every SDDL descriptor, and complete file/directory/hash inventory are validated. A pre-restore copy is then created. The restore copy uses Robocopy /MIR and rejects exit codes 4 or above. Before live data is modified, the pre-restore copy is independently inventoried and every relative file path, directory path, file length and SHA-256 hash is compared with the stopped live source; a mismatch aborts restore. The script restores directory and file security descriptors and verifies owner/group, non-normalized control flags, resource-manager control data, and exact DACL/SACL ACE byte sequences after read-back. ACE order is preserved because it affects access checks; only defaulted/auto-inherited bookkeeping flags are normalized. SACL capture and read-back explicitly use Get-Acl -Audit; capture, restoration and verification fail closed if the operator lacks the required Windows security privileges. It then verifies the complete restored file inventory and SHA-256 values. The app pool is restarted only after all mandatory restore stages succeed. If IIS stop or rollback-copy verification fails before live-data modification begins, the script attempts to restore the original running state. If restore fails after live-data modification begins, the pool is intentionally left stopped for operator investigation. If mandatory audit persistence fails after a successful restore, the script attempts to stop IIS again.

The rollback copy is a data-file copy, not a substitute for a separately verified backup of the target's original ACLs. Do not treat it as a complete rollback unless its permissions and application-level state have separately been validated.

## Audit evidence

Both scripts append JSON Lines records to .patchbolt-recovery-audit.jsonl in the backup root (for backup) or backup parent (for restore). Events include UTC timestamp, operation, backup identifier, source/destination, manifest result, permission result, outcome and failure reason. Credentials and configuration values are not written. Protect the audit file from modification and export it to the organization's central audit store.

## Failure handling

- Preserve the backup, partial output, audit file and pre-restore copy.
- Do not restart IIS manually until the failure has been understood and the data/permissions have been verified.
- Record the exact error and affected relative path in the change record; do not add secrets to tickets or logs.
- Correct the underlying path, storage, privilege or integrity issue and validate the backup again before retrying.
- If the audit write fails, the script reports failure even if the file copy completed.

## Security and known limitations

- SDDL records owner, group, DACL and any SACL information visible to the backup operator. Read-back verification compares descriptor structure rather than raw SDDL text: owner, group, control flags (except defaulted/auto-inherited bookkeeping), resource-manager control data, and DACL/SACL ACE bytes in their original order. ACE order is not normalized because it can change access-check results. Missing or changed ACEs are rejected. Capture and restore are fail-closed when required information cannot be read or applied. Actual SACL/owner restoration depends on Windows privileges and target-domain identity availability.
- Cross-domain SID translation, inaccessible accounts, EFS private keys, certificate stores, registry state, IIS configuration, database transaction consistency, external service state and application-level readiness are not included in this file-tree backup. Back up and validate those components using their supported procedures.
- The JSON manifest is not digitally signed or keyed. SHA-256 detects data alteration relative to the manifest, but an attacker with write access to both backup files and manifest could replace both. Protect backup storage with restricted write access and immutable/offline copies; do not treat this format alone as cryptographic authenticity.
- Audit records are append-only by script convention, not tamper-proof. The final audit file is opened with a no-follow handle, inspected through that handle, and appended through the same handle to prevent a final-component check/open redirection race. The audit directory and its ancestors must still be protected by restrictive ACLs against untrusted concurrent writers; this does not make the log tamper-proof. Forward records to a protected central audit service.
- CI includes a child-process termination test at a defined pre-mutation restore boundary: the simulated app pool is marked stopped, the restore process is force-terminated before the live-data mirror, and the test verifies that the pool remains stopped and live data is unchanged. Power-loss simulation and process termination during/after the destructive mirror have not been tested. No production restore or disaster-recovery drill is implied by using these scripts. A real Windows recovery drill requires an isolated authorized environment and separately recorded evidence.

## Recovery verification

After restore, independently verify:
- IIS pool state and application health/readiness.
- SQLite integrity and schema readiness using the application's documented checks.
- Package repository contents and hashes.
- Application identities, roles, filesystem access and Windows authentication.
- Audit history, inventory, manual-job history and other required business records.
- External services, certificates, scheduled tasks and endpoint integrations.

Complete docs/RESTORE-DRILL-WORKSHEET.md for a controlled exercise. Template completion is not proof of execution.
