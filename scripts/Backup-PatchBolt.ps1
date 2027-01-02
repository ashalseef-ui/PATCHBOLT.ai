[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $AppPoolName,
    [Parameter(Mandatory)] [string] $DataDirectory,
    [Parameter(Mandatory)] [string] $BackupRoot
)
$ErrorActionPreference = 'Stop'
Import-Module WebAdministration -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'PatchBolt.PathSafety.psm1') -Force -ErrorAction Stop
Import-Module (Join-Path $PSScriptRoot 'PatchBolt.BackupIntegrity.psm1') -Force -ErrorAction Stop

$data = [IO.Path]::GetFullPath($DataDirectory)
$root = [IO.Path]::GetFullPath($BackupRoot)
if (-not (Test-Path -LiteralPath $data -PathType Container)) { throw "PatchBolt data directory does not exist: $data" }
Assert-NoReparsePointPath -Path $data
Assert-NoReparsePoints -Directory $data
if (Test-PathOverlap -First $root -Second $data) { throw 'Backup root and live data directory must not contain one another.' }
if (-not (Test-Path -LiteralPath $root)) { New-Item -ItemType Directory -Path $root -Force -ErrorAction Stop | Out-Null }
if (-not (Test-Path -LiteralPath $root -PathType Container)) { throw 'Backup root must be a directory.' }
Assert-NoReparsePointPath -Path $root
Assert-NoReparsePoints -Directory $root
$backupId = [Guid]::NewGuid().ToString('N')
$destination = Join-Path $root ("PatchBolt-" + [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss') + '-' + $backupId.Substring(0,8))
if (Test-Path -LiteralPath $destination) { throw "Backup destination already exists: $destination" }
New-Item -ItemType Directory -Path $destination -ErrorAction Stop | Out-Null
$auditPath = Join-Path $root '.patchbolt-recovery-audit.jsonl'
$poolStarted = $false; $manifestResult = 'NotStarted'; $permissionResult = 'NotStarted'
$outcome = 'Failed'; $failureReason = $null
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
    $sourceInventory = Get-PBTreeInventory -Root $data -CaptureSecurity
    if ($sourceInventory.Files.Count -eq 0) { throw 'Source data contains no files; refusing to create an empty backup.' }
    & robocopy.exe $data $destination /E /COPY:DAT /DCOPY:DAT /R:2 /W:5 /XJ /NP
    $copyCode = $LASTEXITCODE
    if ($copyCode -ge 4) { throw "Robocopy backup failed or reported mismatches (exit code $copyCode)." }
    Assert-NoReparsePoints -Directory $destination
    $copiedInventory = Get-PBTreeInventory -Root $destination
    if ($copiedInventory.Files.Count -ne $sourceInventory.Files.Count -or $copiedInventory.Directories.Count -ne $sourceInventory.Directories.Count) {
        throw 'Copied backup file or directory count differs from the stopped source inventory.'
    }
    $sourceMap = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($f in $sourceInventory.Files) { $sourceMap.Add($f.Path, $f) }
    foreach ($f in $copiedInventory.Files) {
        if (-not $sourceMap.ContainsKey($f.Path)) { throw "Unexpected copied file: $($f.Path)" }
        $src = $sourceMap[$f.Path]
        if ($f.Length -ne $src.Length -or $f.Sha256 -ne $src.Sha256) { throw "Copied file differs from source: $($f.Path)" }
    }
    foreach ($d in $sourceInventory.Directories) {
        if (-not ($copiedInventory.Directories | Where-Object { $_.Path -ieq $d.Path })) { throw "Copied directory is missing: $($d.Path)" }
    }
    $permissionResult = 'Captured'
    $manifest = [pscustomobject]@{
        FormatVersion = 2; BackupId = $backupId; CreatedUtc = [DateTime]::UtcNow.ToString('O')
        SourceDirectory = $data; FileCount = $sourceInventory.Files.Count; DirectoryCount = $sourceInventory.Directories.Count
        Files = @($sourceInventory.Files); Directories = @($sourceInventory.Directories)
        SecurityDescriptors = @($sourceInventory.SecurityDescriptors)
        RobocopyExitCode = $copyCode
    }
    $manifestPath = Join-Path $destination '.patchbolt-backup-manifest.json'
    Write-PBAtomicJson -Value $manifest -Path $manifestPath
    $manifestResult = 'CreatedAndSourceCompared'
    $outcome = 'Succeeded'
}
catch {
    $failureReason = $_.Exception.Message
    throw
}
finally {
    $restartFailure = $null
    if ($poolStarted) {
        try {
            Start-WebAppPool -Name $AppPoolName -ErrorAction Stop
            $deadline = (Get-Date).AddMinutes(2)
            do { Start-Sleep -Seconds 2; $state = (Get-WebAppPoolState -Name $AppPoolName -ErrorAction Stop).Value }
            while ($state -ne 'Started' -and (Get-Date) -lt $deadline)
            if ($state -ne 'Started') { throw "IIS application pool '$AppPoolName' did not restart." }
        } catch { $restartFailure = $_.Exception.Message; $outcome = 'Failed'; $failureReason = if ($failureReason) { "$failureReason; IIS restart: $restartFailure" } else { "IIS restart: $restartFailure" } }
    }
    try { Write-PBAuditEvent -AuditPath $auditPath -Operation 'Backup' -BackupId $backupId -Source $data -Destination $destination -ManifestResult $manifestResult -PermissionResult $permissionResult -Outcome $outcome -FailureReason $failureReason }
    catch { throw "Backup operation outcome '$outcome' but mandatory audit write failed: $($_.Exception.Message)" }
    if ($restartFailure) { throw $restartFailure }
}
if ($outcome -ne 'Succeeded') { throw "Backup failed: $failureReason" }
Write-Output "Backup completed, source-compared and ACL-captured: $destination"
