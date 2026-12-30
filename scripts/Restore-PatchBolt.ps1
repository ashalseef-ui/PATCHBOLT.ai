[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $AppPoolName,
    [Parameter(Mandatory)] [string] $BackupDirectory,
    [Parameter(Mandatory)] [string] $DataDirectory,
    [Parameter(Mandatory)] [string] $RollbackRoot,
    [Parameter(Mandatory)] [switch] $ConfirmRestore
)

$ErrorActionPreference = 'Stop'
if (-not $ConfirmRestore) {
    throw 'Restore is destructive. Re-run with -ConfirmRestore after reviewing the backup and target paths.'
}
Import-Module WebAdministration

$backup = [IO.Path]::GetFullPath($BackupDirectory)
$data = [IO.Path]::GetFullPath($DataDirectory)
$rollbackRoot = [IO.Path]::GetFullPath($RollbackRoot)
$manifestPath = Join-Path $backup '.patchbolt-backup-manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    throw 'Backup manifest is missing.'
}
if ([string]::Equals($rollbackRoot.TrimEnd('\'), $data.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase) -or
    $rollbackRoot.StartsWith($data.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or
    $data.StartsWith($rollbackRoot.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Rollback root and live data directory must not contain one another.'
}
if ([string]::Equals($backup.TrimEnd('\'), $data.TrimEnd('\'), [StringComparison]::OrdinalIgnoreCase) -or
    $backup.StartsWith($data.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or
    $data.StartsWith($backup.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Backup source and live data directory must be separate and must not contain one another.'
}

$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($manifest.FormatVersion -ne 1 -or $null -eq $manifest.Files) {
    throw 'Unsupported or invalid backup manifest.'
}
$backupPrefix = $backup.TrimEnd('\') + '\'
foreach ($entry in $manifest.Files) {
    if ([string]::IsNullOrWhiteSpace($entry.Path) -or [IO.Path]::IsPathRooted($entry.Path)) {
        throw 'Backup manifest contains an invalid relative path.'
    }
    $source = [IO.Path]::GetFullPath((Join-Path $backup $entry.Path))
    if (-not $source.StartsWith($backupPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Backup manifest contains a path outside the backup directory.'
    }
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
        throw "Backup file is missing: $($entry.Path)"
    }
    $file = Get-Item -LiteralPath $source
    if ($file.Length -ne [long]$entry.Length) {
        throw "Backup file size mismatch: $($entry.Path)"
    }
    $hash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    if ($hash -ne $entry.Sha256) {
        throw "Backup SHA-256 mismatch: $($entry.Path)"
    }
}

New-Item -ItemType Directory -Path $rollbackRoot -Force | Out-Null
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$rollback = Join-Path $rollbackRoot "PatchBolt-before-restore-$stamp"
New-Item -ItemType Directory -Path $rollback -Force | Out-Null
$poolStarted = $false
$restoreSucceeded = $false
try {
    $pool = Get-WebAppPoolState -Name $AppPoolName -ErrorAction Stop
    $poolStarted = $pool.Value -eq 'Started'
    if ($poolStarted) {
        Stop-WebAppPool -Name $AppPoolName
        $deadline = (Get-Date).AddMinutes(2)
        do {
            Start-Sleep -Seconds 2
            $state = (Get-WebAppPoolState -Name $AppPoolName).Value
        } while ($state -ne 'Stopped' -and (Get-Date) -lt $deadline)
        if ($state -ne 'Stopped') { throw "IIS application pool '$AppPoolName' did not stop." }
    }

    if (Test-Path -LiteralPath $data -PathType Container) {
        & robocopy.exe $data $rollback /E /COPY:DAT /DCOPY:DAT /R:2 /W:5 /XJ /NP
        if ($LASTEXITCODE -ge 8) { throw "Pre-restore rollback copy failed with exit code $LASTEXITCODE." }
    }

    New-Item -ItemType Directory -Path $data -Force | Out-Null
    & robocopy.exe $backup $data /MIR /COPY:DAT /DCOPY:DAT /R:2 /W:5 /XJ /NP
    if ($LASTEXITCODE -ge 8) { throw "Restore copy failed with exit code $LASTEXITCODE. Previous data copy: $rollback" }
    Remove-Item -LiteralPath (Join-Path $data '.patchbolt-backup-manifest.json') -Force -ErrorAction SilentlyContinue

    foreach ($entry in $manifest.Files) {
        $target = [IO.Path]::GetFullPath((Join-Path $data $entry.Path))
        $dataPrefix = $data.TrimEnd('\') + '\'
        if (-not $target.StartsWith($dataPrefix, [StringComparison]::OrdinalIgnoreCase)) {
            throw 'Restore target path escaped the configured data directory.'
        }
        if (-not (Test-Path -LiteralPath $target -PathType Leaf)) {
            throw "Restored file is missing: $($entry.Path)"
        }
        $file = Get-Item -LiteralPath $target
        if ($file.Length -ne [long]$entry.Length -or
            (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash -ne $entry.Sha256) {
            throw "Restored file verification failed: $($entry.Path)"
        }
    }
    $restoreSucceeded = $true
    Write-Output "Restore and SHA-256 verification completed. Pre-restore copy: $rollback"
}
finally {
    if ($poolStarted -and $restoreSucceeded) {
        Start-WebAppPool -Name $AppPoolName
        $deadline = (Get-Date).AddMinutes(2)
        do {
            Start-Sleep -Seconds 2
            $state = (Get-WebAppPoolState -Name $AppPoolName).Value
        } while ($state -ne 'Started' -and (Get-Date) -lt $deadline)
        if ($state -ne 'Started') { throw "IIS application pool '$AppPoolName' did not restart." }
    }
    elseif ($poolStarted) {
        Write-Warning "Restore failed. IIS application pool '$AppPoolName' is intentionally left stopped. Review the error and pre-restore copy before recovery."
    }
}
