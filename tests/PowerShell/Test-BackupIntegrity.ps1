$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\..\scripts\PatchBolt.BackupIntegrity.psm1') -Force
Import-Module (Join-Path $PSScriptRoot '..\..\scripts\PatchBolt.PathSafety.psm1') -Force

function Assert-True([bool]$Value,[string]$Message) { if (-not $Value) { throw $Message } }
function Assert-Throws([scriptblock]$Action,[string]$Message) {
    $threw = $false
    try { & $Action | Out-Null } catch { $threw = $true }
    if (-not $threw) { throw $Message }
}

# Mock IIS cmdlets to exercise state transitions and failure paths without IIS.
$global:PatchBoltFakePoolState = 'Started'
$global:PatchBoltFakeStopFailure = $false
$global:PatchBoltFakeStartFailure = $false
$global:PatchBoltFakeStopNoOp = $false
$global:PatchBoltFakeStartNoOp = $false
function global:Get-WebAppPoolState([string]$Name) { [pscustomobject]@{ Value = $global:PatchBoltFakePoolState } }
function global:Stop-WebAppPool([string]$Name) {
    if ($global:PatchBoltFakeStopFailure) { throw 'Simulated IIS stop failure.' }
    if (-not $global:PatchBoltFakeStopNoOp) { $global:PatchBoltFakePoolState = 'Stopped' }
}
function global:Start-WebAppPool([string]$Name) {
    if ($global:PatchBoltFakeStartFailure) { throw 'Simulated IIS start failure.' }
    if (-not $global:PatchBoltFakeStartNoOp) { $global:PatchBoltFakePoolState = 'Started' }
}
function global:Start-Sleep([int]$Seconds) { }
$global:PatchBoltFakeSetAclFailure = $false
function global:Set-Acl {
    param([string]$LiteralPath,[object]$AclObject)
    if ($global:PatchBoltFakeSetAclFailure) { throw 'Access is denied (simulated missing ACL privilege).' }
    Microsoft.PowerShell.Security\Set-Acl -LiteralPath $LiteralPath -AclObject $AclObject -ErrorAction Stop
}

$global:PatchBoltFakeSaclFailure = $false
function global:Get-Acl {
    [CmdletBinding()]
    param([string]$LiteralPath,[switch]$Audit)
    if ($Audit -and $global:PatchBoltFakeSaclFailure) {
        throw 'Access is denied (simulated missing SeSecurityPrivilege for SACL read).'
    }
    if ($Audit) {
        Microsoft.PowerShell.Security\Get-Acl -LiteralPath $LiteralPath -Audit -ErrorAction Stop
    } else {
        Microsoft.PowerShell.Security\Get-Acl -LiteralPath $LiteralPath -ErrorAction Stop
    }
}

$global:PatchBoltFakePoolState = 'Started'
Set-PBAppPoolState -Name 'PatchBolt-Test' -DesiredState Stopped -TimeoutSeconds 1 -PollIntervalSeconds 1
Assert-True ($global:PatchBoltFakePoolState -eq 'Stopped') 'IIS stop transition must wait for and confirm Stopped state.'
$global:PatchBoltFakePoolState = 'Started'
$global:PatchBoltFakeStopFailure = $true
Assert-Throws { Set-PBAppPoolState -Name 'PatchBolt-Test' -DesiredState Stopped -TimeoutSeconds 1 -PollIntervalSeconds 1 } 'IIS stop command failure must be surfaced.'
$global:PatchBoltFakeStopFailure = $false
$global:PatchBoltFakeStopNoOp = $true
$global:PatchBoltFakePoolState = 'Started'
Assert-Throws { Set-PBAppPoolState -Name 'PatchBolt-Test' -DesiredState Stopped -TimeoutSeconds 1 -PollIntervalSeconds 1 } 'IIS stop timeout must be surfaced when the pool remains Started.'
$global:PatchBoltFakeStopNoOp = $false
$global:PatchBoltFakePoolState = 'Stopped'
Set-PBAppPoolState -Name 'PatchBolt-Test' -DesiredState Started -TimeoutSeconds 1 -PollIntervalSeconds 1
Assert-True ($global:PatchBoltFakePoolState -eq 'Started') 'IIS start transition must wait for and confirm Started state.'
$global:PatchBoltFakePoolState = 'Stopped'
$global:PatchBoltFakeStartFailure = $true
Assert-Throws { Set-PBAppPoolState -Name 'PatchBolt-Test' -DesiredState Started -TimeoutSeconds 1 -PollIntervalSeconds 1 } 'IIS start command failure must be surfaced.'
$global:PatchBoltFakeStartFailure = $false
$global:PatchBoltFakeStartNoOp = $true
$global:PatchBoltFakePoolState = 'Stopped'
Assert-Throws { Set-PBAppPoolState -Name 'PatchBolt-Test' -DesiredState Started -TimeoutSeconds 1 -PollIntervalSeconds 1 } 'IIS start timeout must be surfaced when the pool remains Stopped.'
$global:PatchBoltFakeStartNoOp = $false
$temp = Join-Path ([IO.Path]::GetTempPath()) ('PatchBolt-BackupIntegrity-' + [Guid]::NewGuid().ToString('N'))
$source = Join-Path $temp 'source'; $backup = Join-Path $temp 'backup'; $audit = Join-Path $temp '.patchbolt-recovery-audit.jsonl'
try {
    New-Item -ItemType Directory -Path (Join-Path $source 'nested') -Force | Out-Null
    New-Item -ItemType Directory -Path (Join-Path $source 'nested\empty-subdirectory') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $source 'nested\data.txt') -Value 'PatchBolt recovery evidence' -NoNewline
    New-Item -ItemType Directory -Path $backup -Force | Out-Null
    $global:PatchBoltFakeSaclFailure = $true
    Assert-Throws { Get-PBTreeInventory -Root $source -CaptureSecurity } 'SACL capture must fail closed when the operator lacks SeSecurityPrivilege.'
    $global:PatchBoltFakeSaclFailure = $false
    $sourceInventory = Get-PBTreeInventory -Root $source -CaptureSecurity
    Assert-True ($sourceInventory.Files.Count -eq 1) 'Valid source inventory should contain one file.'
    Assert-True ($sourceInventory.Directories.Count -eq 2) 'Directory inventory should include nested and empty directories.'
    Assert-True ($sourceInventory.SecurityDescriptors.Count -eq 4) 'ACL inventory must include root, both nested directories and file.'
    Get-ChildItem -LiteralPath $source -Force | Copy-Item -Destination $backup -Recurse -Force
    $backupInventory = Get-PBTreeInventory -Root $backup -AllowManifest
    $manifest = [pscustomobject]@{
        FormatVersion = 2; BackupId = 'test-backup'; CreatedUtc = [DateTime]::UtcNow.ToString('O')
        SourceDirectory = $source; FileCount = $sourceInventory.Files.Count; DirectoryCount = $sourceInventory.Directories.Count
        Files = @($sourceInventory.Files); Directories = @($sourceInventory.Directories)
        SecurityDescriptors = @($sourceInventory.SecurityDescriptors); RobocopyExitCode = 1
    }
    $manifestPath = Join-Path $backup '.patchbolt-backup-manifest.json'
    Write-PBAtomicJson -Value $manifest -Path $manifestPath
    # Replacing an existing manifest must be atomic on both .NET Framework and .NET.
    Write-PBAtomicJson -Value $manifest -Path $manifestPath
    Assert-PBManifestMatchesTree -Root $backup -Manifest (Get-Content $manifestPath -Raw | ConvertFrom-Json) -VerifyHashes | Out-Null

    $badCountManifest = $manifest | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    $badCountManifest.FileCount = 99
    Assert-Throws { Assert-PBManifestMatchesTree -Root $backup -Manifest $badCountManifest -VerifyHashes } 'Manifest summary counts that disagree with detailed inventory must be rejected.'

    $badAclManifest = $manifest | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    $badAclManifest.SecurityDescriptors[0].Sddl = 'not-a-security-descriptor'
    Assert-Throws { Assert-PBManifestMatchesTree -Root $backup -Manifest $badAclManifest -VerifyHashes } 'Malformed ACL SDDL must be rejected during preflight before restore changes the live tree.'
    $tamperedManifest = $manifest | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    $tamperedManifest.Files[0].Sha256 = ('0' * 64)
    Assert-Throws { Assert-PBManifestMatchesTree -Root $backup -Manifest $tamperedManifest -VerifyHashes } 'Tampered manifest hashes must be rejected.'

    $duplicateFileManifest = $manifest | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    $duplicateFileManifest.Files = @($duplicateFileManifest.Files) + @($duplicateFileManifest.Files[0])
    $duplicateFileManifest.FileCount = 2
    Assert-Throws { Assert-PBManifestMatchesTree -Root $backup -Manifest $duplicateFileManifest -VerifyHashes } 'Duplicate manifest file paths must be rejected.'

    $caseCollisionManifest = $manifest | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    $caseCollision = $caseCollisionManifest.Files[0] | ConvertTo-Json | ConvertFrom-Json
    $caseCollision.Path = ([string]$caseCollision.Path).ToUpperInvariant()
    $caseCollisionManifest.Files = @($caseCollisionManifest.Files) + @($caseCollision)
    $caseCollisionManifest.FileCount = 2
    Assert-Throws { Assert-PBManifestMatchesTree -Root $backup -Manifest $caseCollisionManifest -VerifyHashes } 'Case-colliding manifest paths must be rejected on Windows.'

    $duplicateDirectoryManifest = $manifest | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    $duplicateDirectoryManifest.Directories = @($duplicateDirectoryManifest.Directories) + @($duplicateDirectoryManifest.Directories[0])
    $duplicateDirectoryManifest.DirectoryCount = @($duplicateDirectoryManifest.Directories).Count
    Assert-Throws { Assert-PBManifestMatchesTree -Root $backup -Manifest $duplicateDirectoryManifest -VerifyHashes } 'Duplicate directory manifest paths must be rejected.'

    $duplicateSecurityManifest = $manifest | ConvertTo-Json -Depth 12 | ConvertFrom-Json
    $duplicateSecurityManifest.SecurityDescriptors = @($duplicateSecurityManifest.SecurityDescriptors) + @($duplicateSecurityManifest.SecurityDescriptors[0])
    Assert-Throws { Assert-PBManifestMatchesTree -Root $backup -Manifest $duplicateSecurityManifest -VerifyHashes } 'Duplicate security descriptor entries must be rejected.'

    $reservedNameTree = Join-Path $temp 'reserved-name'
    New-Item -ItemType Directory -Path $reservedNameTree | Out-Null
    Set-Content -LiteralPath (Join-Path $reservedNameTree '.patchbolt-backup-manifest.json') -Value 'not a PatchBolt manifest'
    Assert-Throws { Get-PBTreeInventory -Root $reservedNameTree } 'A live data tree may not contain the reserved manifest filename.'

    $empty = Join-Path $temp 'empty'; New-Item -ItemType Directory -Path $empty | Out-Null
    Assert-Throws { Assert-PBManifestMatchesTree -Root $empty -Manifest $manifest -VerifyHashes } 'Empty/incomplete backup must be rejected.'
    Assert-Throws { Assert-PBRelativePath '..\escape' } 'Traversal path must be rejected.'
    Assert-Throws { Assert-PBRelativePath 'C:\outside' } 'Rooted path must be rejected.'

    # Unexpected and missing empty directories are integrity failures even
    # when file hashes and counts would otherwise be unchanged.
    New-Item -ItemType Directory -Path (Join-Path $backup 'unexpected-directory') | Out-Null
    Assert-Throws { Assert-PBManifestMatchesTree -Root $backup -Manifest $manifest -VerifyHashes } 'Unexpected directory must be rejected.'
    Remove-Item -LiteralPath (Join-Path $backup 'unexpected-directory') -Force
    Remove-Item -LiteralPath (Join-Path $backup 'nested\empty-subdirectory') -Force
    Assert-Throws { Assert-PBManifestMatchesTree -Root $backup -Manifest $manifest -VerifyHashes } 'Missing empty directory must be rejected.'
    New-Item -ItemType Directory -Path (Join-Path $backup 'nested\empty-subdirectory') -Force | Out-Null
    Set-Content -LiteralPath (Join-Path $backup 'unexpected.txt') -Value 'unexpected'
    Assert-Throws { Assert-PBManifestMatchesTree -Root $backup -Manifest $manifest -VerifyHashes } 'Unexpected file must be rejected.'
    Remove-Item -LiteralPath (Join-Path $backup 'unexpected.txt')
    Remove-Item -LiteralPath (Join-Path $backup 'nested\data.txt')
    Assert-Throws { Assert-PBManifestMatchesTree -Root $backup -Manifest $manifest -VerifyHashes } 'Missing file must be rejected.'
    Copy-Item -LiteralPath (Join-Path $source 'nested\data.txt') -Destination (Join-Path $backup 'nested\data.txt')
    Set-Content -LiteralPath (Join-Path $backup 'nested\data.txt') -Value 'altered' -NoNewline
    Assert-Throws { Assert-PBManifestMatchesTree -Root $backup -Manifest $manifest -VerifyHashes } 'Hash mismatch must be rejected.'
    Set-Content -LiteralPath (Join-Path $backup 'nested\data.txt') -Value 'PatchBolt recovery evidence' -NoNewline
    Assert-PBManifestMatchesTree -Root $backup -Manifest $manifest -VerifyHashes | Out-Null

    $corrupt = '{ invalid manifest'
    Assert-Throws { $corrupt | ConvertFrom-Json -ErrorAction Stop } 'Corrupt manifest JSON must be rejected.'
    $aclBefore = Get-PBTreeInventory -Root $backup -CaptureSecurity -AllowManifest
    $global:PatchBoltFakeSetAclFailure = $true
    Assert-Throws { Set-PBSecurityDescriptors -Root $backup -Descriptors @($aclBefore.SecurityDescriptors) } 'Insufficient ACL privileges must fail closed and surface the Set-Acl error.'
    $global:PatchBoltFakeSetAclFailure = $false
    Set-PBSecurityDescriptors -Root $backup -Descriptors @($aclBefore.SecurityDescriptors)
    $aclAfter = Get-PBTreeInventory -Root $backup -CaptureSecurity -AllowManifest
    Assert-True ($aclAfter.SecurityDescriptors.Count -eq $aclBefore.SecurityDescriptors.Count) 'ACL restore must leave a complete descriptor inventory.'
    Assert-Throws { Write-PBAtomicJson -Value $manifest -Path (Join-Path $temp 'missing-parent\manifest.json') } 'Atomic manifest write must fail when parent is unavailable.'

    $sameDescriptor = (Get-Acl -LiteralPath $source).Sddl
    Assert-True (Test-PBSecurityDescriptorEquivalent -ExpectedSddl $sameDescriptor -ActualSddl $sameDescriptor) 'Identical security descriptors must compare semantically equal.'
    $unprotectedSddl = 'O:SYG:SYD:(A;;FA;;;SY)'
    $protectedSddl = 'O:SYG:SYD:P(A;;FA;;;SY)'
    Assert-True (-not (Test-PBSecurityDescriptorEquivalent -ExpectedSddl $unprotectedSddl -ActualSddl $protectedSddl)) 'DACL protection differences must not be ignored during semantic comparison.'
    $allowThenDeny = 'O:SYG:SYD:(A;;FA;;;SY)(D;;FA;;;WD)'
    $denyThenAllow = 'O:SYG:SYD:(D;;FA;;;WD)(A;;FA;;;SY)'
    Assert-True (-not (Test-PBSecurityDescriptorEquivalent -ExpectedSddl $allowThenDeny -ActualSddl $denyThenAllow)) 'Reordered allow/deny ACEs must remain a mismatch because ACE order affects access checks.'

    $saclFirst = 'O:SYG:SYD:(A;;FA;;;SY)S:(AU;SAFA;FA;;;WD)(AU;SAFA;FR;;;WD)'
    $saclReversed = 'O:SYG:SYD:(A;;FA;;;SY)S:(AU;SAFA;FR;;;WD)(AU;SAFA;FA;;;WD)'
    Assert-True (-not (Test-PBSecurityDescriptorEquivalent -ExpectedSddl $saclFirst -ActualSddl $saclReversed)) 'Reordered SACL audit ACEs must remain a mismatch.'
    Assert-True (-not (Test-PBSecurityDescriptorEquivalent -ExpectedSddl $unprotectedSddl -ActualSddl $saclFirst)) 'A present SACL must not compare equal to an absent SACL.'
    $inheritedAce = 'O:SYG:SYD:(A;ID;FA;;;SY)'
    Assert-True (-not (Test-PBSecurityDescriptorEquivalent -ExpectedSddl $unprotectedSddl -ActualSddl $inheritedAce)) 'Inherited ACE flags must remain part of semantic ACL equality.'
    $differentOwner = 'O:BA' + 'G:SYD:(A;;FA;;;SY)'
    $differentGroup = 'O:SYG:BA' + 'D:(A;;FA;;;SY)'
    Assert-True (-not (Test-PBSecurityDescriptorEquivalent -ExpectedSddl $unprotectedSddl -ActualSddl $differentOwner)) 'Owner differences must remain a mismatch.'
    Assert-True (-not (Test-PBSecurityDescriptorEquivalent -ExpectedSddl $unprotectedSddl -ActualSddl $differentGroup)) 'Group differences must remain a mismatch.'

    # Windows can set the DACL auto-inherited bookkeeping bit during Set-Acl.
    # The ACE inventory must still match; only that metadata bit is normalized.
    $rawDescriptor = [Security.AccessControl.RawSecurityDescriptor]::new($sameDescriptor)
    $autoInheritedFlags = $rawDescriptor.ControlFlags -bor [Security.AccessControl.ControlFlags]::DiscretionaryAclAutoInherited
    $autoInheritedDescriptor = [Security.AccessControl.RawSecurityDescriptor]::new(
        $autoInheritedFlags, $rawDescriptor.Owner, $rawDescriptor.Group,
        $rawDescriptor.SystemAcl, $rawDescriptor.DiscretionaryAcl
    ).GetSddlForm([Security.AccessControl.AccessControlSections]::All)
    Assert-True (Test-PBSecurityDescriptorEquivalent -ExpectedSddl $sameDescriptor -ActualSddl $autoInheritedDescriptor) 'DACL auto-inherited metadata must not fail an otherwise identical ACL round-trip.'

    # A protected DACL changes inheritance semantics and must remain a mismatch.
    $protectedFlags = $rawDescriptor.ControlFlags -bor [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected
    $protectedDescriptor = [Security.AccessControl.RawSecurityDescriptor]::new(
        $protectedFlags, $rawDescriptor.Owner, $rawDescriptor.Group,
        $rawDescriptor.SystemAcl, $rawDescriptor.DiscretionaryAcl
    ).GetSddlForm([Security.AccessControl.AccessControlSections]::All)
    Assert-True (-not (Test-PBSecurityDescriptorEquivalent -ExpectedSddl $sameDescriptor -ActualSddl $protectedDescriptor)) 'DACL protection differences must remain detectable.'

    Assert-Throws {
        Set-PBSecurityDescriptors -Root $backup -Descriptors @([pscustomobject]@{ Path = '.'; Kind = 'Directory'; Sddl = 'not-a-security-descriptor' })
    } 'Invalid ACL data must be rejected rather than silently accepted.'

    $changedDescriptor = (Get-Acl -LiteralPath $empty).Sddl
    if ($sameDescriptor -cne $changedDescriptor) {
        Assert-True (-not (Test-PBSecurityDescriptorEquivalent -ExpectedSddl $sameDescriptor -ActualSddl $changedDescriptor)) 'Different security descriptors must not compare equal.'
    }
    $sameTree = Get-PBTreeInventory -Root $source
    $sameTreeCopy = Get-PBTreeInventory -Root $backup -AllowManifest
    Assert-PBTreeInventoriesEqual -Expected $sameTree -Actual $sameTreeCopy -Context 'Test copy' | Out-Null
    $badTreeCopy = [pscustomobject]@{ Files = @(); Directories = @($sameTreeCopy.Directories) }
    Assert-Throws { Assert-PBTreeInventoriesEqual -Expected $sameTree -Actual $badTreeCopy -Context 'Tampered rollback copy' } 'Rollback inventory mismatch must be rejected.'

    Assert-Throws {
        Write-PBAuditEvent -AuditPath (Join-Path $temp 'missing-audit-parent\audit.jsonl') -Operation 'Restore' -BackupId 'test-backup' -Source $backup -Destination $source -ManifestResult 'Verified' -PermissionResult 'Restored' -Outcome 'Succeeded' -FailureReason ''
    } 'Audit write must fail closed when its destination directory is unavailable.'

    Write-PBAuditEvent -AuditPath $audit -Operation 'Backup' -BackupId 'test-backup' -Source $source -Destination $backup -ManifestResult 'Verified' -PermissionResult 'Captured' -Outcome 'Succeeded' -FailureReason ''
    $auditLink = Join-Path $temp 'audit-reparse-link.jsonl'
    New-Item -ItemType SymbolicLink -Path $auditLink -Target $audit -ErrorAction Stop | Out-Null
    Assert-Throws {
        Write-PBAuditEvent -AuditPath $auditLink -Operation 'Restore' -BackupId 'test-backup' -Source $backup -Destination $source -ManifestResult 'Verified' -PermissionResult 'Restored' -Outcome 'Succeeded' -FailureReason ''
    } 'Audit writes must reject a reparse-point audit file.'
    # Prove the race harness exercises both a valid append and a safely
    # rejected reparse-point open before racing final-component replacement.
    $raceAudit = Join-Path $temp 'audit-race.jsonl'
    $raceTarget = Join-Path $temp 'audit-race-target.jsonl'
    $raceLink = Join-Path $temp 'audit-race-link.jsonl'
    $raceReady = Join-Path $temp 'audit-race-ready.txt'
    Set-Content -LiteralPath $raceTarget -Value 'outside-target-must-remain-unchanged' -NoNewline
    [IO.File]::WriteAllText($raceAudit, 'ordinary-file')
    $raceSuccessfulAppends = 0
    Write-PBAuditEvent -AuditPath $raceAudit -Operation 'Restore' -BackupId 'race-positive-control' -Source $backup -Destination $source -ManifestResult 'Verified' -PermissionResult 'Restored' -Outcome 'Succeeded' -FailureReason ''
    $raceSuccessfulAppends++
    New-Item -ItemType SymbolicLink -Path $raceLink -Target $raceTarget -ErrorAction Stop | Out-Null
    $raceRejectedOpens = 0
    try {
        Write-PBAuditEvent -AuditPath $raceLink -Operation 'Restore' -BackupId 'race-negative-control' -Source $backup -Destination $source -ManifestResult 'Verified' -PermissionResult 'Restored' -Outcome 'Succeeded' -FailureReason ''
    } catch {
        $raceRejectedOpens++
    }
    Assert-True ($raceSuccessfulAppends -ge 1) 'Race harness must prove an ordinary audit-file append succeeds.'
    Assert-True ($raceRejectedOpens -ge 1) 'Race harness must prove an audit open is rejected while a reparse point is present.'
    Remove-Item -LiteralPath $raceLink -Force
    $raceJob = Start-Job -ArgumentList $raceAudit,$raceTarget,$raceReady -ScriptBlock {
        param($auditPath,$targetPath,$readyPath)
        while ($true) {
            try {
                if ([IO.File]::Exists($auditPath)) { [IO.File]::Delete($auditPath) }
                New-Item -ItemType SymbolicLink -Path $auditPath -Target $targetPath -ErrorAction Stop | Out-Null
                Set-Content -LiteralPath $readyPath -Value 'ready' -NoNewline
                Start-Sleep -Milliseconds 2
                [IO.File]::Delete($auditPath)
                [IO.File]::WriteAllText($auditPath, 'ordinary-file')
                Start-Sleep -Milliseconds 2
            } catch { Start-Sleep -Milliseconds 1 }
        }
    }
    try {
        $raceDeadline = (Get-Date).AddSeconds(10)
        while (-not (Test-Path -LiteralPath $raceReady) -and (Get-Date) -lt $raceDeadline) { Start-Sleep -Milliseconds 50 }
        Assert-True (Test-Path -LiteralPath $raceReady) 'Concurrent audit path replacer must start before the race test.'
        for ($raceAttempt = 0; $raceAttempt -lt 100; $raceAttempt++) {
            try {
                Write-PBAuditEvent -AuditPath $raceAudit -Operation 'Restore' -BackupId 'race-test' -Source $backup -Destination $source -ManifestResult 'Verified' -PermissionResult 'Restored' -Outcome 'Succeeded' -FailureReason ''
            } catch {
                # A rejected open while the symlink is present is an expected safe outcome.
            }
        }
    } finally {
        if ($null -ne $raceJob) { Stop-Job -Job $raceJob -ErrorAction SilentlyContinue; Remove-Job -Job $raceJob -Force -ErrorAction SilentlyContinue }
        if ([IO.File]::Exists($raceAudit)) { [IO.File]::Delete($raceAudit) }
        if (Test-Path -LiteralPath $raceReady) { Remove-Item -LiteralPath $raceReady -Force -ErrorAction SilentlyContinue }
    }
    Assert-True ((Get-Content -LiteralPath $raceTarget -Raw) -eq 'outside-target-must-remain-unchanged') 'Concurrent reparse-point replacement must never redirect audit bytes to the external target.'

    $events = @(Get-Content -LiteralPath $audit)
    Assert-True ($events.Count -eq 1) 'Audit event must be persisted.'
    $event = $events[0] | ConvertFrom-Json
    Assert-True ($event.Operation -eq 'Backup' -and $event.BackupId -eq 'test-backup' -and $event.Outcome -eq 'Succeeded') 'Audit event fields must be consistent.'
}
finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue }
}
Write-Host 'PatchBolt backup-integrity tests passed.'
