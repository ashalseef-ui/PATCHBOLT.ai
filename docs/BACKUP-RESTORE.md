# Backup and restore runbook

## Scope and prerequisites

The scripts in `scripts/` perform an offline file-level backup of the configured PatchBolt data directory, which contains the SQLite database and central package repository. They stop the IIS application pool before copying so SQLite is not being written while the database and package files are captured.

Run from an elevated Windows PowerShell 5.1 or later session on the PatchBolt host. The IIS `WebAdministration` module and `robocopy.exe` must be available. Use a dedicated backup volume or protected network destination; do not place backups inside the live data directory or vice versa.

The IIS application-pool identity should have only the access required for normal application operation. Backup operators need controlled read access to the data directory and write access to the backup destination. Protect backups as sensitive enterprise operational data.

**NTFS security descriptors:** Robocopy uses `/COPY:DAT` and `/DCOPY:DAT` for the data copy; NTFS security descriptors are captured separately in the backup manifest and reapplied by the restore script. The restore verifies owner, group, DACL, SACL and applicable control flags by semantic descriptor comparison. Run the scripts from an elevated session with the Windows privileges required to read and restore the captured owner/audit information. If Windows denies any required ACL operation or read-back differs, restore fails closed and the application pool is left stopped when it had been running. Independently review the resulting ACLs before returning the host to service. Do not grant routine administrators direct write access to the database or package store.

## Create a backup

Example:

```powershell
.\scripts\Backup-PatchBolt.ps1 `
  -AppPoolName 'PatchBolt' `
  -DataDirectory 'D:\ProgramData\PatchBolt.ai' `
  -BackupRoot 'E:\PatchBolt-Backups'
```

The script:
1. Validates that the live data and backup paths do not contain one another, and rejects reparse-point roots, existing ancestors and descendants in both the source and backup tree.
2. Stops the named application pool if it was running and waits for it to stop.
3. Captures a source inventory containing every relative file path, byte length and SHA-256, every directory (including empty directories), and the root/file/directory NTFS security descriptors.
4. Copies the data directory with Robocopy, then independently compares the copied file and directory inventory and verifies every copied file hash against the stopped source.
5. Writes `.patchbolt-backup-manifest.json` atomically with the verified file/directory inventory and captured owner/group/DACL/SACL descriptors.
6. Restarts the application pool if it was running before the backup and records the operation outcome in the recovery audit log.

A Robocopy exit code of 4 or higher is treated as failure; codes 4–7 indicate mismatches or extra files and are rejected rather than accepted as a clean copy. Keep multiple dated backups and copy them to a separate protected location. Do not treat a successful copy as proof of recoverability until a restore drill passes. The backup manifest records each file's relative path, size and SHA-256, every directory including empty directories, and the captured security descriptors; restore rejects missing, duplicate, unmanifested or reparse-point files and verifies the restored file inventory again. These hashes detect accidental corruption and file/manifest inconsistency, but they do not prove authenticity if an attacker can replace both the backup and its manifest. Protect the backup destination with restrictive ACLs and encryption, and keep an independently protected/off-host copy.

## Restore a backup

Restore is destructive and requires the explicit `-ConfirmRestore` switch. Review the source backup and target path first. The optional `-IisTransitionTimeoutSeconds` parameter bounds each IIS stop/start state transition (default 120 seconds; accepted range 1–600). If the requested state is not observed before the timeout, the restore fails closed; before the destructive mirror begins, it attempts to restore the pool's original running state.

```powershell
.\scripts\Restore-PatchBolt.ps1 `
  -AppPoolName 'PatchBolt' `
  -BackupDirectory 'E:\PatchBolt-Backups\PatchBolt-YYYYMMDD-HHMMSS' `
  -DataDirectory 'D:\ProgramData\PatchBolt.ai' `
  -RollbackRoot 'E:\PatchBolt-Rollback' `
  -IisTransitionTimeoutSeconds 120 `
  -ConfirmRestore
```

Before opening the manifest, the restore script rejects reparse points anywhere in the backup tree (including the manifest itself) and in an existing live-data destination tree. It validates the manifest format, summary counts, unique relative paths, complete security-descriptor inventory and parseability of every SDDL descriptor, then validates every backup file hash before stopping IIS. It then makes a pre-restore copy of the current data and independently verifies that copy. Immediately before the destructive mirror it rechecks the backup/live path trees for reparse points and revalidates the backup manifest and file hashes, catching changes introduced after initial preflight. It then mirrors the backup into the live directory, verifies restored sizes and SHA-256 hashes, and restarts the pool if it was running before restore and verification succeeds. If stopping IIS or creating/verifying the pre-restore copy fails before the live-data mirror begins, the script attempts to return the pool to its original running state. Once live-data modification begins, any restore or verification failure intentionally leaves the pool stopped; preserve both the backup and pre-restore copy and review the failure before recovery. If mandatory audit persistence fails after a successful restore, the script attempts to stop the pool again and reports both failures if it cannot. The script also rejects reparse-point ancestors for the backup, live data and rollback paths, including existing path components above the configured directory. After restore, independently review the restored NTFS ACLs and confirm that the intended app-pool identity and authorized administrators have the required access.

## Required restore drill

The automated Windows CI suite invokes the real backup/restore scripts with real Robocopy and NTFS ACL operations but a simulated WebAdministration/IIS adapter. It also force-terminates a child restore process after the simulated pool stops and before live-data modification. These checks are not a substitute for a real IIS-hosted restore drill or a power-loss test.

Before production use, perform a controlled restore to a non-production host or isolated data directory. Verify:
- The database opens and schema migrations remain valid.
- Device inventory, identity history, audit history and manual job history are present.
- Package metadata and all package file hashes match.
- The live data directory ACL grants only the intended app-pool identity and authorized administrators the required access.
- The web app starts and `/health/ready` returns ready.
- The app pool is running and the expected Windows authentication / role mappings still work.

The scripts are initial operational tooling and require validation on the target Windows Server/IIS version, storage ACLs and backup destination before they are treated as production-approved. They do not configure backup encryption, off-host replication, retention, or disaster-recovery infrastructure.
