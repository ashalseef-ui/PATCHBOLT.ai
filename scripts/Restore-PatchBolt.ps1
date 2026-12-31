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


function Get-CanonicalBoundaryPath {
    param([Parameter(Mandatory)][string] $Path)

    $full = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetPathRoot($full)
    if (-not [string]::IsNullOrEmpty($root) -and
        [string]::Equals($full, $root, [StringComparison]::OrdinalIgnoreCase)) {
        return $root
    }
    return $full.TrimEnd([char[]]@('\', '/'))
}

function Test-PathOverlap {
    param(
        [Parameter(Mandatory)][string] $First,
        [Parameter(Mandatory)][string] $Second
    )

    $firstPath = Get-CanonicalBoundaryPath $First
    $secondPath = Get-CanonicalBoundaryPath $Second
    $firstPrefix = if ($firstPath.EndsWith('\') -or $firstPath.EndsWith('/')) { $firstPath } else { $firstPath + '\' }
    $secondPrefix = if ($secondPath.EndsWith('\') -or $secondPath.EndsWith('/')) { $secondPath } else { $secondPath + '\' }

    return (
        [string]::Equals($firstPath, $secondPath, [StringComparison]::OrdinalIgnoreCase) -or
        $firstPath.StartsWith($secondPrefix, [StringComparison]::OrdinalIgnoreCase) -or
        $secondPath.StartsWith($firstPrefix, [StringComparison]::OrdinalIgnoreCase)
    )
}

function Assert-NoReparsePointPath {
    param([Parameter(Mandatory)][string] $Path)

    $current = [IO.Path]::GetFullPath($Path)
    while (-not [string]::IsNullOrWhiteSpace($current)) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Restore path or an ancestor is a reparse point: $($item.FullName)"
            }
        }

        $parent = Split-Path -Path $current -Parent
        if ([string]::IsNullOrWhiteSpace($parent) -or
            [string]::Equals($parent, $current, [StringComparison]::OrdinalIgnoreCase)) {
            break
        }
        $current = $parent
    }
}

function Assert-NoReparsePointRoot {
    param([Parameter(Mandatory)][string] $Directory)

    if (Test-Path -LiteralPath $Directory) {
        $item = Get-Item -LiteralPath $Directory -Force -ErrorAction Stop
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Restore path root is a reparse point: $($item.FullName)"
        }
    }
}

$backup = [IO.Path]::GetFullPath($BackupDirectory)
$data = [IO.Path]::GetFullPath($DataDirectory)
$rollbackRoot = [IO.Path]::GetFullPath($RollbackRoot)
$manifestPath = Join-Path $backup '.patchbolt-backup-manifest.json'
Assert-NoReparsePointPath -Path $backup
Assert-NoReparsePointPath -Path $data
Assert-NoReparsePointPath -Path $rollbackRoot

if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    throw 'Backup manifest is missing.'
}
if (Test-PathOverlap -First $rollbackRoot -Second $data) {
    throw 'Rollback root and live data directory must not contain one another.'
}
if (Test-PathOverlap -First $backup -Second $data) {
    throw 'Backup source and live data directory must be separate and must not contain one another.'
}
if (Test-PathOverlap -First $rollbackRoot -Second $backup) {
    throw 'Rollback root and backup source must be separate and must not contain one another.'
}

$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($manifest.FormatVersion -ne 1 -or $null -eq $manifest.Files) {
    throw 'Unsupported or invalid backup manifest.'
}
# PowerShell may unwrap a one-element JSON array during assignment. Normalize it
# explicitly so a valid backup containing exactly one file is still accepted.
$manifestFiles = @($manifest.Files)
if ($manifestFiles.Count -eq 0) {
    throw 'Backup manifest contains no data files.'
}
$backupPrefix = $backup.TrimEnd('\') + '\'
$manifestPaths = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($entry in $manifestFiles) {
    if ([string]::IsNullOrWhiteSpace($entry.Path) -or [IO.Path]::IsPathRooted($entry.Path) -or
        $entry.Path.Contains(':') -or $entry.Path.Contains([char]0) -or
        @($entry.Path -split '[\\/]') -contains '..' -or
        @($entry.Path -split '[\\/]') -contains '.') {
        throw 'Backup manifest contains an invalid relative path.'
    }
    $source = [IO.Path]::GetFullPath((Join-Path $backup $entry.Path))
    if (-not $source.StartsWith($backupPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Backup manifest contains a path outside the backup directory.'
    }
    if (-not $manifestPaths.Add($entry.Path)) {
        throw 'Backup manifest contains duplicate file paths.'
    }
    if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
        throw "Backup file is missing: $($entry.Path)"
    }
    $file = Get-Item -LiteralPath $source -Force
    if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Backup file is a reparse point: $($entry.Path)"
    }
    if ($file.Length -ne [long]$entry.Length) {
        throw "Backup file size mismatch: $($entry.Path)"
    }
    $hash = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    if ($hash -ne $entry.Sha256) {
        throw "Backup SHA-256 mismatch: $($entry.Path)"
    }
}

# Robocopy /MIR must never copy files that were not covered by the backup manifest.
$actualFiles = @(Get-ChildItem -LiteralPath $backup -File -Recurse -Force |
    Where-Object { $_.FullName -ne $manifestPath })
if ($actualFiles.Count -ne $manifestPaths.Count) {
    throw 'Backup contains files that do not exactly match its manifest.'
}
foreach ($actual in $actualFiles) {
    if (($actual.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Backup contains a reparse-point file: $($actual.FullName)"
    }
    $relative = $actual.FullName.Substring($backupPrefix.Length)
    if (-not $manifestPaths.Contains($relative)) {
        throw "Backup contains an unmanifested file: $relative"
    }
}
$backupDirectories = @(Get-ChildItem -LiteralPath $backup -Directory -Recurse -Force)
if ($backupDirectories | Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 }) {
    throw 'Backup contains a reparse-point directory.'
}

New-Item -ItemType Directory -Path $rollbackRoot -Force | Out-Null
Assert-NoReparsePointPath -Path $rollbackRoot
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$rollback = Join-Path $rollbackRoot "PatchBolt-before-restore-$stamp"
if (Test-Path -LiteralPath $rollback) {
    throw "Rollback destination already exists; retry after the current restore attempt or choose a new rollback root: $rollback"
}
New-Item -ItemType Directory -Path $rollback -ErrorAction Stop | Out-Null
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
    Assert-NoReparsePointPath -Path $data
    & robocopy.exe $backup $data /MIR /COPY:DAT /DCOPY:DAT /R:2 /W:5 /XJ /NP
    if ($LASTEXITCODE -ge 8) { throw "Restore copy failed with exit code $LASTEXITCODE. Previous data copy: $rollback" }
    Remove-Item -LiteralPath (Join-Path $data '.patchbolt-backup-manifest.json') -Force -ErrorAction SilentlyContinue

    $dataPrefix = $data.TrimEnd('\') + '\'
    foreach ($entry in $manifestFiles) {
        $target = [IO.Path]::GetFullPath((Join-Path $data $entry.Path))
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
    $restoredFiles = @(Get-ChildItem -LiteralPath $data -File -Recurse -Force)
    if ($restoredFiles.Count -ne $manifestPaths.Count) {
        throw 'Restored data contains files that do not exactly match the backup manifest.'
    }
    foreach ($restored in $restoredFiles) {
        if (($restored.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Restored data contains a reparse-point file: $($restored.FullName)"
        }
        $relative = $restored.FullName.Substring($dataPrefix.Length)
        if (-not $manifestPaths.Contains($relative)) {
            throw "Restored data contains an unmanifested file: $relative"
        }
    }
    $restoredDirectories = @(Get-ChildItem -LiteralPath $data -Directory -Recurse -Force)
    if ($restoredDirectories | Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 }) {
        throw 'Restored data contains a reparse-point directory.'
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
