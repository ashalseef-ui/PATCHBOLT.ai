[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $AppPoolName,
    [Parameter(Mandatory)] [string] $BackupDirectory,
    [Parameter(Mandatory)] [string] $DataDirectory,
    [Parameter(Mandatory)] [string] $RollbackRoot,
    [Parameter(Mandatory)] [switch] $ConfirmRestore
)
$ErrorActionPreference = 'Stop'
if (-not $ConfirmRestore) { throw 'Restore is destructive. Re-run with -ConfirmRestore after reviewing the backup and target paths.' }
Import-Module WebAdministration -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'PatchBolt.PathSafety.psm1') -Force -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'PatchBolt.BackupIntegrity.psm1') -Force -ErrorAction Stop

$backup = [IO.Path]::GetFullPath($BackupDirectory)
$data = [IO.Path]::GetFullPath($DataDirectory)
$rollbackRoot = [IO.Path]::GetFullPath($RollbackRoot)
$manifestPath = Join-Path $backup '.patchbolt-backup-manifest.json'
Assert-NoReparsePointPath -Path $backup
Assert-NoReparsePoints -Directory $backup
Assert-NoReparsePointPath -Path $data
Assert-NoReparsePointPath -Path $rollbackRoot
if (Test-Path -LiteralPath $data -PathType Container) { Assert-NoReparsePoints -Directory $data }
if (Test-PathOverlap -First $rollbackRoot -Second $data) { throw 'Rollback root and live data directory must not contain one another.' }
if (Test-PathOverlap -First $backup -Second $data) { throw 'Backup source and live data directory must be separate.' }
if (Test-PathOverlap -First $rollbackRoot -Second $backup) { throw 'Rollback root and backup source must be separate.' }
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'Backup manifest is missing.' }

$manifestResult = 'Failed'; $permissionResult = 'NotStarted'; $outcome = 'Failed'; $failureReason = $null
$manifest = $null; $backupId = 'Unknown'; $auditPath = Join-Path (Split-Path -Parent $backup) '.patchbolt-recovery-audit.jsonl'
try {
    $manifest = Get-Content -LiteralPath $manifestPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    $backupId = [string]$manifest.BackupId
    Assert-PBManifestMatchesTree -Root $backup -Manifest $manifest -VerifyHashes | Out-Null
    $manifestResult = 'Verified'
} catch {
    $failureReason = $_.Exception.Message
    $auditFailure = $null
    try { Write-PBAuditEvent -AuditPath $auditPath -Operation 'Restore' -BackupId $backupId -Source $backup -Destination $data -ManifestResult $manifestResult -PermissionResult $permissionResult -Outcome 'Failed' -FailureReason $failureReason }
    catch { $auditFailure = $_.Exception.Message }
    if ($auditFailure) { throw "Backup rejected before application modification: $failureReason. Mandatory audit write also failed: $auditFailure" }
    throw "Backup rejected before application modification: $failureReason"
}

if (-not (Test-Path -LiteralPath $rollbackRoot -PathType Container)) { New-Item -ItemType Directory -Path $rollbackRoot -Force -ErrorAction Stop | Out-Null }
Assert-NoReparsePointPath -Path $rollbackRoot
$rollback = Join-Path $rollbackRoot ("PatchBolt-before-restore-" + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss') + '-' + [Guid]::NewGuid().ToString('N').Substring(0,8))
New-Item -ItemType Directory -Path $rollback -ErrorAction Stop | Out-Null
$poolStarted = $false; $restoreSucceeded = $false; $restoreMutationStarted = $false
try {
    $pool = Get-WebAppPoolState -Name $AppPoolName -ErrorAction Stop
    $poolStarted = $pool.Value -eq 'Started'
    if ($poolStarted) {
        Stop-WebAppPool -Name $AppPoolName -ErrorAction Stop
        $deadline = (Get-Date).AddMinutes(2)
        do { Start-Sleep -Seconds 2; $state = (Get-WebAppPoolState -Name $AppPoolName -ErrorAction Stop).Value }
        while ($state -ne 'Stopped' -and (Get-Date) -lt $deadline)
        if ($state -ne 'Stopped') { throw "IIS application pool '$AppPoolName' did not stop." }
    }
    if (Test-Path -LiteralPath $data -PathType Container) {
        & robocopy.exe $data $rollback /E /COPY:DAT /DCOPY:DAT /R:2 /W:5 /XJ /NP
        $rollbackCode = $LASTEXITCODE
        if ($rollbackCode -ge 4) { throw "Pre-restore rollback copy failed or reported mismatches (exit code $rollbackCode)." }
        $liveInventory = Get-PBTreeInventory -Root $data
        $rollbackInventory = Get-PBTreeInventory -Root $rollback
        Assert-PBTreeInventoriesEqual -Expected $liveInventory -Actual $rollbackInventory -Context 'Pre-restore rollback copy' | Out-Null
    }
    $restoreMutationStarted = $true
    New-Item -ItemType Directory -Path $data -Force -ErrorAction Stop | Out-Null
    Assert-NoReparsePointPath -Path $data
    & robocopy.exe $backup $data /MIR /COPY:DAT /DCOPY:DAT /R:2 /W:5 /XJ /NP /XF '.patchbolt-backup-manifest.json'
    $restoreCode = $LASTEXITCODE
    if ($restoreCode -ge 4) { throw "Restore copy failed or reported mismatches (exit code $restoreCode). Pre-restore copy: $rollback" }
    $targetManifest = Join-Path $data '.patchbolt-backup-manifest.json'
    if (Test-Path -LiteralPath $targetManifest) { Remove-Item -LiteralPath $targetManifest -Force -ErrorAction Stop }

    Set-PBSecurityDescriptors -Root $data -Descriptors @($manifest.SecurityDescriptors)
    $permissionResult = 'Restored'
    $restoredInventory = Get-PBTreeInventory -Root $data
    if ($restoredInventory.Files.Count -ne @($manifest.Files).Count -or $restoredInventory.Directories.Count -ne @($manifest.Directories).Count) {
        throw 'Restored file or directory count differs from the verified manifest.'
    }
    $expected = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in @($manifest.Files)) { $expected.Add($entry.Path, $entry) }
    foreach ($file in $restoredInventory.Files) {
        if (-not $expected.ContainsKey($file.Path)) { throw "Unexpected restored file: $($file.Path)" }
        $entry = $expected[$file.Path]
        if ($file.Length -ne [long]$entry.Length -or $file.Sha256 -ne $entry.Sha256) { throw "Restored file verification failed: $($file.Path)" }
    }
    foreach ($dir in @($manifest.Directories)) {
        if (-not ($restoredInventory.Directories | Where-Object { $_.Path -ieq $dir.Path })) { throw "Restored directory is missing: $($dir.Path)" }
    }
    $restoreSucceeded = $true
    $outcome = 'Succeeded'
}
catch {
    $failureReason = $_.Exception.Message
    throw
}
finally {
    if ($poolStarted -and ($restoreSucceeded -or -not $restoreMutationStarted)) {
        # If no destructive mirror began, recover the original running state even
        # when stopping IIS or creating the rollback copy failed.
        try {
            Start-WebAppPool -Name $AppPoolName -ErrorAction Stop
            $deadline = (Get-Date).AddMinutes(2)
            do { Start-Sleep -Seconds 2; $state = (Get-WebAppPoolState -Name $AppPoolName -ErrorAction Stop).Value }
            while ($state -ne 'Started' -and (Get-Date) -lt $deadline)
            if ($state -ne 'Started') { throw "IIS application pool '$AppPoolName' did not restart." }
        } catch { $outcome = 'Failed'; $failureReason = if ($failureReason) { "$failureReason; IIS restart: $($_.Exception.Message)" } else { "IIS restart: $($_.Exception.Message)" } }
    } elseif ($poolStarted) {
        Write-Warning "Restore failed after live-data modification began. IIS application pool '$AppPoolName' is intentionally left stopped. Preserve rollback copy: $rollback"
    }
    try { Write-PBAuditEvent -AuditPath $auditPath -Operation 'Restore' -BackupId $backupId -Source $backup -Destination $data -ManifestResult $manifestResult -PermissionResult $permissionResult -Outcome $outcome -FailureReason $failureReason }
    catch {
        $outcome = 'Failed'
        $failureReason = "Mandatory audit write failed: $($_.Exception.Message)"
        if ($poolStarted -and $restoreSucceeded) {
            try {
                Stop-WebAppPool -Name $AppPoolName -ErrorAction Stop
                $deadline = (Get-Date).AddMinutes(2)
                do { Start-Sleep -Seconds 2; $state = (Get-WebAppPoolState -Name $AppPoolName -ErrorAction Stop).Value }
                while ($state -ne 'Stopped' -and (Get-Date) -lt $deadline)
                if ($state -ne 'Stopped') { throw "IIS application pool '$AppPoolName' did not stop after mandatory audit failure." }
            } catch { $failureReason += "; failed to stop IIS after audit failure: $($_.Exception.Message)" }
        }
    }
}
if ($outcome -ne 'Succeeded') { throw "Restore did not complete successfully. $failureReason. Pre-restore copy: $rollback" }
Write-Output "Restore, SHA-256 inventory and ACL restoration completed. Pre-restore copy: $rollback"
