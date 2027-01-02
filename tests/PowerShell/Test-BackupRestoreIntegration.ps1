$ErrorActionPreference = 'Stop'

function Assert-True([bool]$Condition,[string]$Message) {
    if (-not $Condition) { throw $Message }
}
function Assert-Throws([scriptblock]$Action,[string]$Message) {
    $threw = $false
    try { & $Action | Out-Null } catch { $threw = $true }
    if (-not $threw) { throw $Message }
}

$temp = Join-Path ([IO.Path]::GetTempPath()) ('PatchBolt-BackupRestore-Integration-' + [Guid]::NewGuid().ToString('N'))
$moduleRoot = Join-Path $temp 'Modules'
$fakeWebModule = Join-Path $moduleRoot 'WebAdministration'
New-Item -ItemType Directory -Path $fakeWebModule -Force | Out-Null
$fakeModuleSource = @'
function Get-WebAppPoolState {
    param([string]$Name)
    if ($global:PBIntegrationGetStateFailure) { throw 'Simulated IIS state query failure.' }
    [pscustomobject]@{ Value = $global:PBIntegrationPoolState }
}
function Stop-WebAppPool {
    param([string]$Name)
    if ($global:PBIntegrationStopFailure) { throw 'Simulated IIS stop failure.' }
    $global:PBIntegrationPoolState = 'Stopped'
}
function Start-WebAppPool {
    param([string]$Name)
    if ($global:PBIntegrationStartFailure) { throw 'Simulated IIS start failure.' }
    $global:PBIntegrationPoolState = 'Started'
}
Export-ModuleMember -Function Get-WebAppPoolState,Stop-WebAppPool,Start-WebAppPool
'@
Set-Content -LiteralPath (Join-Path $fakeWebModule 'WebAdministration.psm1') -Value $fakeModuleSource -Encoding UTF8
$env:PSModulePath = $moduleRoot + [IO.Path]::PathSeparator + $env:PSModulePath
Get-Module WebAdministration | Remove-Module -Force -ErrorAction SilentlyContinue
Import-Module WebAdministration -Force -ErrorAction Stop

$global:PBIntegrationPoolState = 'Started'
$global:PBIntegrationGetStateFailure = $false
$global:PBIntegrationStopFailure = $false
$global:PBIntegrationStartFailure = $false

$source = Join-Path $temp 'live-data'
$backupRoot = Join-Path $temp 'backups'
$rollbackRoot = Join-Path $temp 'rollbacks'
$auditPath = Join-Path $backupRoot '.patchbolt-recovery-audit.jsonl'
$backupScript = Join-Path $PSScriptRoot '..\..\scripts\Backup-PatchBolt.ps1'
$restoreScript = Join-Path $PSScriptRoot '..\..\scripts\Restore-PatchBolt.ps1'
try {
    New-Item -ItemType Directory -Path (Join-Path $source 'nested') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $source 'empty-directory') -Force | Out-Null
    New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Value 'original-recovery-content' -NoNewline

    # Exercise the real backup script, real Robocopy and NTFS ACL capture.
    & $backupScript -AppPoolName 'PatchBolt-Test' -DataDirectory $source -BackupRoot $backupRoot | Out-Null
    Assert-True ($global:PBIntegrationPoolState -eq 'Started') 'Backup must return IIS to its original Started state.'
    $backupDirectory = Get-ChildItem -LiteralPath $backupRoot -Directory -Force |
        Where-Object { $_.Name -like 'PatchBolt-*' } | Select-Object -First 1
    Assert-True ($null -ne $backupDirectory) 'Backup script must create a dated backup directory.'
    $backup = $backupDirectory.FullName
    Assert-True (Test-Path -LiteralPath (Join-Path $backup '.patchbolt-backup-manifest.json') -PathType Leaf) 'Successful backup must contain a completed manifest.'

    # Change live data, then exercise the real destructive restore and verified rollback copy.
    Set-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Value 'changed-live-content' -NoNewline
    Set-Content -LiteralPath (Join-Path $source 'unexpected.txt') -Value 'remove-me' -NoNewline
    & $restoreScript -AppPoolName 'PatchBolt-Test' -BackupDirectory $backup -DataDirectory $source -RollbackRoot $rollbackRoot -ConfirmRestore | Out-Null
    Assert-True ((Get-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Raw) -eq 'original-recovery-content') 'Restore must return the backed-up file content.'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $source 'unexpected.txt'))) 'Restore mirror must remove files absent from the backup.'
    Assert-True ($global:PBIntegrationPoolState -eq 'Started') 'Successful restore must restart an originally running pool.'
    $rollbackDirectory = Get-ChildItem -LiteralPath $rollbackRoot -Directory -Force | Select-Object -First 1
    Assert-True ($null -ne $rollbackDirectory) 'Restore must preserve a pre-restore copy.'
    Assert-True ((Get-Content -LiteralPath (Join-Path $rollbackDirectory.FullName 'nested\data.txt') -Raw) -eq 'changed-live-content') 'Rollback copy must preserve the exact pre-restore content.'

    # A stop failure occurs before live-data mutation; original pool state and data must be preserved.
    Set-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Value 'must-survive-stop-failure' -NoNewline
    $global:PBIntegrationStopFailure = $true
    Assert-Throws {
        & $restoreScript -AppPoolName 'PatchBolt-Test' -BackupDirectory $backup -DataDirectory $source -RollbackRoot $rollbackRoot -ConfirmRestore | Out-Null
    } 'Restore must fail when IIS refuses to stop.'
    $global:PBIntegrationStopFailure = $false
    Assert-True ($global:PBIntegrationPoolState -eq 'Started') 'A pre-mutation stop failure must preserve the original running pool state.'
    Assert-True ((Get-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Raw) -eq 'must-survive-stop-failure') 'A pre-mutation stop failure must not modify live data.'

    # A start failure after restore must report failure and leave the pool stopped.
    $global:PBIntegrationStartFailure = $true
    Assert-Throws {
        & $restoreScript -AppPoolName 'PatchBolt-Test' -BackupDirectory $backup -DataDirectory $source -RollbackRoot $rollbackRoot -ConfirmRestore | Out-Null
    } 'Restore must report an IIS restart failure.'
    $global:PBIntegrationStartFailure = $false
    Assert-True ($global:PBIntegrationPoolState -eq 'Stopped') 'An IIS restart failure must not be reported as a successful running service.'
    Assert-True ((Get-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Raw) -eq 'original-recovery-content') 'Data verification must still complete before a failed IIS restart is reported.'

    # A reparse-point audit destination must fail closed and trigger a best-effort IIS stop.
    $global:PBIntegrationPoolState = 'Started'
    if (Test-Path -LiteralPath $auditPath) { Remove-Item -LiteralPath $auditPath -Force }
    $auditTarget = Join-Path $temp 'audit-target.jsonl'
    Set-Content -LiteralPath $auditTarget -Value 'protected-target' -NoNewline
    New-Item -ItemType SymbolicLink -Path $auditPath -Target $auditTarget -ErrorAction Stop | Out-Null
    Assert-Throws {
        & $restoreScript -AppPoolName 'PatchBolt-Test' -BackupDirectory $backup -DataDirectory $source -RollbackRoot $rollbackRoot -ConfirmRestore | Out-Null
    } 'Restore must fail if mandatory audit output is redirected through a reparse point.'
    Assert-True ($global:PBIntegrationPoolState -eq 'Stopped') 'Audit failure after restore must attempt to stop IIS again.'
    Assert-True ((Get-Content -LiteralPath $auditTarget -Raw) -eq 'protected-target') 'Audit reparse-point rejection must not append to the redirected target.'
}
finally {
    if (Test-Path -LiteralPath $auditPath) {
        $auditItem = Get-Item -LiteralPath $auditPath -Force -ErrorAction SilentlyContinue
        if ($null -ne $auditItem -and ($auditItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            Remove-Item -LiteralPath $auditPath -Force -ErrorAction SilentlyContinue
        }
    }
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue }
    Remove-Module WebAdministration -Force -ErrorAction SilentlyContinue
}
Write-Host 'PatchBolt backup/restore Windows integration tests passed.'
