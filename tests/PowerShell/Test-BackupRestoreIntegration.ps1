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
    if ($env:PBIntegrationStateFile) {
        [pscustomobject]@{ Value = (Get-Content -LiteralPath $env:PBIntegrationStateFile -Raw).Trim() }
    } else {
        if ($global:PBIntegrationGetStateFailure) { throw 'Simulated IIS state query failure.' }
        [pscustomobject]@{ Value = $global:PBIntegrationPoolState }
    }
}
function Stop-WebAppPool {
    param([string]$Name)
    if ($env:PBIntegrationStateFile) {
        if ($env:PBIntegrationNeverStop -ne '1') {
            Set-Content -LiteralPath $env:PBIntegrationStateFile -Value 'Stopped' -NoNewline
        }
        if ($env:PBIntegrationStopMarker) { Set-Content -LiteralPath $env:PBIntegrationStopMarker -Value 'Stopped' -NoNewline }
        if ($env:PBIntegrationHoldAfterStop -eq '1') { Start-Sleep -Seconds 60 }
        return
    }
    if ($env:PBIntegrationNeverStop -eq '1') { return }
    if ($global:PBIntegrationStopFailure) { throw 'Simulated IIS stop failure.' }
    $global:PBIntegrationPoolState = 'Stopped'
}
function Start-WebAppPool {
    param([string]$Name)
    if ($env:PBIntegrationStateFile) {
        Set-Content -LiteralPath $env:PBIntegrationStateFile -Value 'Started' -NoNewline
        return
    }
    if ($global:PBIntegrationStartFailure) { throw 'Simulated IIS start failure.' }
    $global:PBIntegrationPoolState = 'Started'
}
Export-ModuleMember -Function Get-WebAppPoolState,Stop-WebAppPool,Start-WebAppPool
'@
Set-Content -LiteralPath (Join-Path $fakeWebModule 'WebAdministration.psm1') -Value $fakeModuleSource -Encoding UTF8
$env:PSModulePath = $moduleRoot + [IO.Path]::PathSeparator + $env:PSModulePath
Get-Module WebAdministration | Remove-Module -Force -ErrorAction SilentlyContinue

$global:PBIntegrationPoolState = 'Started'
$global:PBIntegrationGetStateFailure = $false
$global:PBIntegrationStopFailure = $false
$global:PBIntegrationStartFailure = $false
$global:PBIntegrationAclFailure = $false
$global:PBIntegrationRobocopyMode = ''
$global:PBIntegrationRobocopyCallCount = 0
$global:PBRealRobocopyPath = (Get-Command robocopy.exe -CommandType Application -ErrorAction Stop | Select-Object -First 1).Source

# A function with the native command's name provides deterministic fault
# injection while delegating all normal operations to the real Windows tool.
function global:robocopy.exe {
    $copyArgs = @($args)
    $isMirror = $copyArgs -contains '/MIR'
    $global:PBIntegrationRobocopyCallCount++
    & $global:PBRealRobocopyPath @copyArgs
    $nativeExit = $LASTEXITCODE
    if (-not $isMirror) {
        $global:PBIntegrationLastRollbackDestination = [string]$copyArgs[1]
    }
    if (-not $isMirror -and $global:PBIntegrationRobocopyMode -eq 'BackupCopyInterrupted') {
        $partialBackupFile = Join-Path $copyArgs[1] 'nested\data.txt'
        if (Test-Path -LiteralPath $partialBackupFile) { Remove-Item -LiteralPath $partialBackupFile -Force }
        $global:LASTEXITCODE = 8
        return
    }
    if (-not $isMirror -and $global:PBIntegrationRobocopyMode -eq 'RollbackCopyFailure') {
        $partialRollbackFile = Join-Path $copyArgs[1] 'nested\data.txt'
        if (Test-Path -LiteralPath $partialRollbackFile) { Remove-Item -LiteralPath $partialRollbackFile -Force }
        $global:LASTEXITCODE = 8
        return
    }
    if (-not $isMirror -and $global:PBIntegrationRobocopyMode -eq 'RollbackCopyMismatch') {
        $rollbackFile = Join-Path $global:PBIntegrationLastRollbackDestination 'nested\data.txt'
        Set-Content -LiteralPath $rollbackFile -Value 'corrupt-rollback-copy' -NoNewline
    }
    if (-not $isMirror -and $global:PBIntegrationRobocopyMode -eq 'InjectBackupReparse') {
        $injectedLink = Join-Path $global:PBIntegrationBackupPath 'race-injected-link.txt'
        New-Item -ItemType SymbolicLink -Path $injectedLink -Target $global:PBIntegrationExternalTarget -ErrorAction Stop | Out-Null
    }
    if ($isMirror -and $global:PBIntegrationRobocopyMode -eq 'RestoreCopyFailure') {
        $global:LASTEXITCODE = 8
        return
    }
    if ($isMirror -and $global:PBIntegrationRobocopyMode -eq 'RestoreHashMismatch') {
        $restoredFile = Join-Path $copyArgs[1] 'nested\data.txt'
        Set-Content -LiteralPath $restoredFile -Value 'post-copy-tampering' -NoNewline
        $global:LASTEXITCODE = 1
        return
    }
    $global:LASTEXITCODE = $nativeExit
}
function global:Set-Acl {
    param([string]$LiteralPath,[object]$AclObject)
    if ($global:PBIntegrationAclFailure) { throw 'Simulated ACL restore privilege failure.' }
    Microsoft.PowerShell.Security\Set-Acl -LiteralPath $LiteralPath -AclObject $AclObject -ErrorAction Stop
}

$source = Join-Path $temp 'live-data'
$backupRoot = Join-Path $temp 'backups'
$rollbackRoot = Join-Path $temp 'rollbacks'
$global:PBIntegrationRollbackRoot = $rollbackRoot
$auditPath = Join-Path $backupRoot '.patchbolt-recovery-audit.jsonl'
$backupScript = Join-Path $PSScriptRoot '..\..\scripts\Backup-PatchBolt.ps1'
$restoreScript = Join-Path $PSScriptRoot '..\..\scripts\Restore-PatchBolt.ps1'
try {
    New-Item -ItemType Directory -Path (Join-Path $source 'nested') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $source 'empty-directory') -Force | Out-Null
    New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Value 'original-recovery-content' -NoNewline

    # A partial backup copy with an error exit must never publish a manifest.
    $global:PBIntegrationRobocopyMode = 'BackupCopyInterrupted'
    $global:PBIntegrationLastRollbackDestination = $null
    Assert-Throws {
        & $backupScript -AppPoolName 'PatchBolt-Test' -DataDirectory $source -BackupRoot $backupRoot | Out-Null
    } 'An interrupted/partial backup copy must fail.'
    $global:PBIntegrationRobocopyMode = ''
    $partialBackup = $global:PBIntegrationLastRollbackDestination
    Assert-True ($global:PBIntegrationPoolState -eq 'Started') 'An interrupted backup must restart an originally running pool.'
    Assert-True ($partialBackup -and (Test-Path -LiteralPath $partialBackup -PathType Container)) 'Interrupted backup must leave a traceable partial destination.'
    Assert-True (-not (Test-Path -LiteralPath (Join-Path $partialBackup '.patchbolt-backup-manifest.json'))) 'Interrupted backup must not publish a completed manifest.'
    Remove-Item -LiteralPath $partialBackup -Recurse -Force

    # Exercise the real backup script, real Robocopy and NTFS ACL capture.
    & $backupScript -AppPoolName 'PatchBolt-Test' -DataDirectory $source -BackupRoot $backupRoot | Out-Null
    Assert-True ($global:PBIntegrationPoolState -eq 'Started') 'Backup must return IIS to its original Started state.'
    $backupDirectory = Get-ChildItem -LiteralPath $backupRoot -Directory -Force |
        Where-Object { $_.Name -like 'PatchBolt-*' } | Select-Object -First 1
    Assert-True ($null -ne $backupDirectory) 'Backup script must create a dated backup directory.'
    $backup = $backupDirectory.FullName
    $global:PBIntegrationBackupPath = $backup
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

    # Restore must also work when the configured destination does not yet exist.
    $missingTarget = Join-Path $temp 'missing-live-target'
    & $restoreScript -AppPoolName 'PatchBolt-Test' -BackupDirectory $backup -DataDirectory $missingTarget -RollbackRoot $rollbackRoot -ConfirmRestore | Out-Null
    Assert-True ((Get-Content -LiteralPath (Join-Path $missingTarget 'nested\data.txt') -Raw) -eq 'original-recovery-content') 'Restore must initialize a missing destination directory.'
    Assert-True ($global:PBIntegrationPoolState -eq 'Started') 'Restore to a missing destination must restart an originally running pool.'

    # An existing but empty destination must be handled as a valid pre-restore tree.
    $emptyTarget = Join-Path $temp 'empty-live-target'
    New-Item -ItemType Directory -Path $emptyTarget -Force | Out-Null
    & $restoreScript -AppPoolName 'PatchBolt-Test' -BackupDirectory $backup -DataDirectory $emptyTarget -RollbackRoot $rollbackRoot -ConfirmRestore | Out-Null
    Assert-True ((Get-Content -LiteralPath (Join-Path $emptyTarget 'nested\data.txt') -Raw) -eq 'original-recovery-content') 'Restore must populate an existing empty destination directory.'
    Assert-True ($global:PBIntegrationPoolState -eq 'Started') 'Restore to an empty destination must restart an originally running pool.'

    # A stop failure occurs before live-data mutation; original pool state and data must be preserved.
    Set-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Value 'must-survive-stop-failure' -NoNewline
    $global:PBIntegrationStopFailure = $true
    Assert-Throws {
        & $restoreScript -AppPoolName 'PatchBolt-Test' -BackupDirectory $backup -DataDirectory $source -RollbackRoot $rollbackRoot -ConfirmRestore | Out-Null
    } 'Restore must fail when IIS refuses to stop.'
    $global:PBIntegrationStopFailure = $false
    Assert-True ($global:PBIntegrationPoolState -eq 'Started') 'A pre-mutation stop failure must preserve the original running pool state.'
    Assert-True ((Get-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Raw) -eq 'must-survive-stop-failure') 'A pre-mutation stop failure must not modify live data.'

    # Rollback copy exit failure must prevent the destructive mirror.
    Set-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Value 'rollback-copy-failure-sentinel' -NoNewline
    $global:PBIntegrationRobocopyMode = 'RollbackCopyFailure'
    $global:PBIntegrationRobocopyCallCount = 0
    Assert-Throws {
        & $restoreScript -AppPoolName 'PatchBolt-Test' -BackupDirectory $backup -DataDirectory $source -RollbackRoot $rollbackRoot -ConfirmRestore | Out-Null
    } 'A failed rollback copy must abort before destructive restore.'
    $global:PBIntegrationRobocopyMode = ''
    Assert-True ($global:PBIntegrationPoolState -eq 'Started') 'Rollback copy failure before mutation must restore the original running pool state.'
    Assert-True ($global:PBIntegrationLastRollbackDestination -and -not (Test-Path -LiteralPath (Join-Path $global:PBIntegrationLastRollbackDestination 'nested\data.txt'))) 'Interrupted rollback copy must leave an incomplete rollback destination.'
    Assert-True ((Get-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Raw) -eq 'rollback-copy-failure-sentinel') 'Rollback copy failure must leave live data unchanged.'

    # Inject a reparse point after the first path validation, during rollback copy.
    # The restore must rescan and reject it before invoking the destructive mirror.
    $externalTarget = Join-Path $temp 'outside-backup-target.txt'
    Set-Content -LiteralPath $externalTarget -Value 'outside-target-must-not-change' -NoNewline
    $global:PBIntegrationExternalTarget = $externalTarget
    $injectedLink = Join-Path $backup 'race-injected-link.txt'
    $global:PBIntegrationRobocopyMode = 'InjectBackupReparse'
    $global:PBIntegrationRobocopyCallCount = 0
    Set-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Value 'must-survive-reparse-insertion' -NoNewline
    Assert-Throws {
        & $restoreScript -AppPoolName 'PatchBolt-Test' -BackupDirectory $backup -DataDirectory $source -RollbackRoot $rollbackRoot -ConfirmRestore | Out-Null
    } 'A backup reparse point inserted after preflight must be rejected before the destructive mirror.'
    $global:PBIntegrationRobocopyMode = ''
    if (Test-Path -LiteralPath $injectedLink) { [IO.File]::Delete($injectedLink) }
    Assert-True ($global:PBIntegrationRobocopyCallCount -eq 1) 'Reparse-point revalidation must abort before the second (destructive mirror) Robocopy call.'
    Assert-True ($global:PBIntegrationPoolState -eq 'Started') 'A reparse-point rejection before mutation must restore the original running pool state.'
    Assert-True ((Get-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Raw) -eq 'must-survive-reparse-insertion') 'A reparse-point inserted before mirror must not change live data.'
    Assert-True ((Get-Content -LiteralPath $externalTarget -Raw) -eq 'outside-target-must-not-change') 'The injected reparse point must not redirect data access to its external target.'

    # A successful Robocopy exit is insufficient: independently detect rollback hash mismatch.
    $global:PBIntegrationRobocopyMode = 'RollbackCopyMismatch'
    $global:PBIntegrationRobocopyCallCount = 0
    $global:PBIntegrationLastRollbackDestination = $null
    $rollbackMismatchError = $null
    try {
        & $restoreScript -AppPoolName 'PatchBolt-Test' -BackupDirectory $backup -DataDirectory $source -RollbackRoot $rollbackRoot -ConfirmRestore | Out-Null
    } catch { $rollbackMismatchError = $_.Exception.Message }
    $global:PBIntegrationRobocopyMode = ''
    $rollbackFileContent = if ($global:PBIntegrationLastRollbackDestination) {
        Get-Content -LiteralPath (Join-Path $global:PBIntegrationLastRollbackDestination 'nested\data.txt') -Raw
    } else { '<missing>' }
    Write-Host "Rollback mismatch failure: $rollbackMismatchError"
    Write-Host "Rollback mismatch destination: $global:PBIntegrationLastRollbackDestination"
    Write-Host "Rollback mismatch fixture content: $rollbackFileContent"
    Assert-True ($global:PBIntegrationLastRollbackDestination -ne $source) 'Rollback copy destination must not be the live data directory.'
    Assert-True ($rollbackFileContent -eq 'corrupt-rollback-copy') 'Fault injection must corrupt the rollback copy, not live data.'
    Assert-True ($rollbackMismatchError -like '*Pre-restore rollback copy file content differs from source*') "A rollback hash mismatch must be detected before the destructive mirror. Actual error: $rollbackMismatchError"
    Assert-True ($global:PBIntegrationPoolState -eq 'Started') 'Rollback inventory mismatch must restore the original running pool state.'
    Assert-True ((Get-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Raw) -eq 'must-survive-reparse-insertion') 'Rollback mismatch must not alter live data.'

    # A restore Robocopy error occurs after the destructive boundary; leave IIS stopped.
    $global:PBIntegrationRobocopyMode = 'RestoreCopyFailure'
    $global:PBIntegrationRobocopyCallCount = 0
    Assert-Throws {
        & $restoreScript -AppPoolName 'PatchBolt-Test' -BackupDirectory $backup -DataDirectory $source -RollbackRoot $rollbackRoot -ConfirmRestore | Out-Null
    } 'A restore Robocopy error must never report success.'
    $global:PBIntegrationRobocopyMode = ''
    Assert-True ($global:PBIntegrationPoolState -eq 'Stopped') 'A restore copy failure after mutation begins must leave IIS stopped.'

    # Detect a post-copy content change even when Robocopy reports a non-error exit.
    $global:PBIntegrationRobocopyMode = 'RestoreHashMismatch'
    $global:PBIntegrationRobocopyCallCount = 0
    Assert-Throws {
        & $restoreScript -AppPoolName 'PatchBolt-Test' -BackupDirectory $backup -DataDirectory $source -RollbackRoot $rollbackRoot -ConfirmRestore | Out-Null
    } 'A post-copy SHA-256 mismatch must never report restore success.'
    $global:PBIntegrationRobocopyMode = ''
    Assert-True ($global:PBIntegrationPoolState -eq 'Stopped') 'A post-copy integrity failure must leave IIS stopped.'

    # ACL restoration failure after the destructive boundary must fail closed.
    $global:PBIntegrationAclFailure = $true
    Assert-Throws {
        & $restoreScript -AppPoolName 'PatchBolt-Test' -BackupDirectory $backup -DataDirectory $source -RollbackRoot $rollbackRoot -ConfirmRestore | Out-Null
    } 'An ACL restore failure must never report success.'
    $global:PBIntegrationAclFailure = $false
    Assert-True ($global:PBIntegrationPoolState -eq 'Stopped') 'An ACL restore failure after mutation begins must leave IIS stopped.'

    # Exercise the real restore orchestration when IIS stop never reaches Stopped.
    # The bounded transition must abort before rollback copy or destructive mirror.
    $global:PBIntegrationPoolState = 'Started'
    $env:PBIntegrationNeverStop = '1'
    Set-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Value 'must-survive-stop-timeout' -NoNewline
    Assert-Throws {
        & $restoreScript -AppPoolName 'PatchBolt-Test' -BackupDirectory $backup -DataDirectory $source -RollbackRoot $rollbackRoot -IisTransitionTimeoutSeconds 1 -ConfirmRestore | Out-Null
    } 'Restore must time out when IIS never reaches Stopped.'
    Remove-Item Env:PBIntegrationNeverStop -ErrorAction SilentlyContinue
    Assert-True ($global:PBIntegrationPoolState -eq 'Started') 'An IIS stop timeout before mutation must preserve the original running state.'
    Assert-True ((Get-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Raw) -eq 'must-survive-stop-timeout') 'An IIS stop timeout must leave live data unchanged.'

    # A start failure after restore must report failure and leave the pool stopped.
    $global:PBIntegrationStartFailure = $true
    Assert-Throws {
        & $restoreScript -AppPoolName 'PatchBolt-Test' -BackupDirectory $backup -DataDirectory $source -RollbackRoot $rollbackRoot -ConfirmRestore | Out-Null
    } 'Restore must report an IIS restart failure.'
    $global:PBIntegrationStartFailure = $false
    Assert-True ($global:PBIntegrationPoolState -eq 'Stopped') 'An IIS restart failure must not be reported as a successful running service.'
    Assert-True ((Get-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Raw) -eq 'original-recovery-content') 'Data verification must still complete before a failed IIS restart is reported.'

    # Kill a child restore process while its simulated IIS stop call is held.
    # The process termination bypasses PowerShell finally; the persisted pool
    # state must remain Stopped and live data must remain untouched.
    $stateFile = Join-Path $temp 'child-pool-state.txt'
    $stopMarker = Join-Path $temp 'child-stop-marker.txt'
    Set-Content -LiteralPath $stateFile -Value 'Started' -NoNewline
    $env:PBIntegrationStateFile = $stateFile
    $env:PBIntegrationStopMarker = $stopMarker
    $env:PBIntegrationHoldAfterStop = '1'
    $childProcess = $null
    try {
        $childCommand = "& '$restoreScript' -AppPoolName 'PatchBolt-Test' -BackupDirectory '$backup' -DataDirectory '$source' -RollbackRoot '$rollbackRoot' -ConfirmRestore"
        $encodedCommand = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($childCommand))
        $childExe = if ($PSVersionTable.PSVersion.Major -ge 6) { Join-Path $PSHOME 'pwsh.exe' } else { Join-Path $PSHOME 'powershell.exe' }
        $childProcess = Start-Process -FilePath $childExe -ArgumentList "-NoProfile -NonInteractive -EncodedCommand $encodedCommand" -PassThru -WindowStyle Hidden
        $deadline = (Get-Date).AddSeconds(30)
        while (-not (Test-Path -LiteralPath $stopMarker) -and -not $childProcess.HasExited -and (Get-Date) -lt $deadline) {
            Start-Sleep -Seconds 1
        }
        Assert-True (Test-Path -LiteralPath $stopMarker) 'Child restore process must reach the IIS stop transition before termination.'
        Stop-Process -Id $childProcess.Id -Force -ErrorAction Stop
        $childProcess.WaitForExit(10000) | Out-Null
        Assert-True ((Get-Content -LiteralPath $stateFile -Raw).Trim() -eq 'Stopped') 'Abrupt termination after IIS stop must leave the pool stopped.'
        Assert-True ((Get-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Raw) -eq 'original-recovery-content') 'Abrupt termination before live-data mutation must leave data unchanged.'
    } finally {
        if ($null -ne $childProcess -and -not $childProcess.HasExited) { Stop-Process -Id $childProcess.Id -Force -ErrorAction SilentlyContinue }
        Remove-Item Env:PBIntegrationStateFile -ErrorAction SilentlyContinue
        Remove-Item Env:PBIntegrationStopMarker -ErrorAction SilentlyContinue
        Remove-Item Env:PBIntegrationHoldAfterStop -ErrorAction SilentlyContinue
        $global:PBIntegrationPoolState = 'Started'
    }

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
