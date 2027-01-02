Set-StrictMode -Version Latest

function Get-PBRelativePath([string]$Root, [string]$Path) {
    # Windows PowerShell 5.1 / .NET Framework has no Path.GetRelativePath.
    $rootFull = [IO.Path]::GetFullPath($Root)
    $pathFull = [IO.Path]::GetFullPath($Path)
    if ([string]::Equals($rootFull.TrimEnd([char[]]@('\','/')), $pathFull.TrimEnd([char[]]@('\','/')), [StringComparison]::OrdinalIgnoreCase)) { return '.' }
    $rootPrefix = $rootFull.TrimEnd([char[]]@('\','/')) + [IO.Path]::DirectorySeparatorChar
    if (-not $pathFull.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Inventory path is outside its configured root.'
    }
    $relative = $pathFull.Substring($rootPrefix.Length)
    return $relative.Replace([IO.Path]::DirectorySeparatorChar, '/').Replace([IO.Path]::AltDirectorySeparatorChar, '/')
}
function Assert-PBRelativePath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path) -or [IO.Path]::IsPathRooted($Path) -or
        $Path.Contains(':') -or $Path.Contains([char]0) -or
        @($Path -split '[\\/]') -contains '..' -or @($Path -split '[\\/]') -contains '.') {
        throw 'Backup manifest contains an invalid relative path.'
    }
}

function Set-PBAppPoolState {
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][ValidateSet('Started','Stopped')][string]$DesiredState,
        [ValidateRange(1,600)][int]$TimeoutSeconds = 120,
        [ValidateRange(1,30)][int]$PollIntervalSeconds = 2
    )
    $currentState = (Get-WebAppPoolState -Name $Name -ErrorAction Stop).Value
    if ($currentState -eq $DesiredState) { return }
    if ($DesiredState -eq 'Stopped') { Stop-WebAppPool -Name $Name -ErrorAction Stop }
    else { Start-WebAppPool -Name $Name -ErrorAction Stop }

    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        Start-Sleep -Seconds $PollIntervalSeconds
        $state = (Get-WebAppPoolState -Name $Name -ErrorAction Stop).Value
    } while ($state -ne $DesiredState -and (Get-Date) -lt $deadline)
    if ($state -ne $DesiredState) {
        throw "IIS application pool '$Name' did not reach state '$DesiredState'."
    }
}
function Write-PBAtomicJson([object]$Value, [string]$Path) {
    $parent = Split-Path -Parent $Path
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'Manifest parent directory is missing.' }
    $temp = Join-Path $parent ('.' + [IO.Path]::GetFileName($Path) + '.' + [Guid]::NewGuid().ToString('N') + '.tmp')
    $replaceBackup = $null
    try {
        $json = ConvertTo-Json -InputObject $Value -Depth 12
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes($json)
        $stream = [IO.File]::Open($temp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
        if ([IO.File]::Exists($Path)) {
            # .NET Framework (Windows PowerShell 5.1) requires a valid backup path
            # for File.Replace; use a unique same-directory backup and remove it only
            # after the atomic replacement succeeds.
            $replaceBackup = Join-Path $parent ('.' + [IO.Path]::GetFileName($Path) + '.' + [Guid]::NewGuid().ToString('N') + '.bak')
            [IO.File]::Replace($temp, $Path, $replaceBackup)
        }
        else { [IO.File]::Move($temp, $Path) }
    } finally {
        if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force -ErrorAction SilentlyContinue }
        if ($replaceBackup -and (Test-Path -LiteralPath $replaceBackup)) { Remove-Item -LiteralPath $replaceBackup -Force -ErrorAction SilentlyContinue }
    }
}

function Write-PBAuditEvent {
    param([string]$AuditPath,[string]$Operation,[string]$BackupId,[string]$Source,[string]$Destination,
          [string]$ManifestResult,[string]$PermissionResult,[string]$Outcome,[string]$FailureReason)
    $event = [ordered]@{
        TimestampUtc = [DateTime]::UtcNow.ToString('O'); Operation = $Operation; BackupId = $BackupId
        Source = $Source; Destination = $Destination; ManifestVerification = $ManifestResult
        PermissionResult = $PermissionResult; Outcome = $Outcome; FailureReason = $FailureReason
    }
    $line = ConvertTo-Json -InputObject $event -Compress
    $parent = [IO.Path]::GetFullPath((Split-Path -Parent $AuditPath))
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { throw 'Audit directory is unavailable.' }
    # Reject redirected parents and an existing audit-file reparse point before
    # opening the append target. The same check is used for backup and restore.
    Assert-NoReparsePointPath -Path $parent
    if (Test-Path -LiteralPath $AuditPath) {
        $auditItem = Get-Item -LiteralPath $AuditPath -Force -ErrorAction Stop
        if ($auditItem.PSIsContainer) { throw 'Audit destination must be a file.' }
        if (($auditItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw 'Audit destination may not be a reparse point.'
        }
        Assert-NoReparsePointPath -Path $AuditPath
    }
    [IO.File]::AppendAllText($AuditPath, $line + [Environment]::NewLine, [Text.UTF8Encoding]::new($false))
}

function Get-PBTreeInventory {
    param([string]$Root,[switch]$CaptureSecurity,[switch]$AllowManifest)
    $files = @(); $directories = @(); $security = @()
    $rootItem = Get-Item -LiteralPath $Root -Force -ErrorAction Stop
    $manifestPath = Join-Path $rootItem.FullName '.patchbolt-backup-manifest.json'
    if ((Test-Path -LiteralPath $manifestPath -PathType Leaf) -and -not $AllowManifest) {
        throw 'The reserved backup-manifest filename is present in a data tree.'
    }
    $allDirs = @($rootItem) + @(Get-ChildItem -LiteralPath $Root -Directory -Recurse -Force -ErrorAction Stop)
    foreach ($dir in $allDirs) {
        if (($dir.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse-point directory rejected: $($dir.FullName)" }
        $rel = Get-PBRelativePath $Root $dir.FullName
        if ($rel -ne '.') { $directories += [pscustomobject]@{ Path = $rel } }
        if ($CaptureSecurity) {
            $acl = Get-Acl -LiteralPath $dir.FullName -ErrorAction Stop
            if ([string]::IsNullOrWhiteSpace($acl.Sddl)) { throw "Could not capture directory security descriptor: $rel" }
            $security += [pscustomobject]@{ Path = $rel; Kind = 'Directory'; Sddl = $acl.Sddl }
        }
    }
    foreach ($file in @(Get-ChildItem -LiteralPath $Root -File -Recurse -Force -ErrorAction Stop | Where-Object {
        -not ($AllowManifest -and [string]::Equals($_.DirectoryName, $rootItem.FullName, [StringComparison]::OrdinalIgnoreCase) -and $_.Name -eq '.patchbolt-backup-manifest.json')
    })) {
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse-point file rejected: $($file.FullName)" }
        $rel = Get-PBRelativePath $Root $file.FullName
        $files += [pscustomobject]@{ Path = $rel; Length = [long]$file.Length; Sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash }
        if ($CaptureSecurity) {
            $acl = Get-Acl -LiteralPath $file.FullName -ErrorAction Stop
            if ([string]::IsNullOrWhiteSpace($acl.Sddl)) { throw "Could not capture file security descriptor: $rel" }
            $security += [pscustomobject]@{ Path = $rel; Kind = 'File'; Sddl = $acl.Sddl }
        }
    }
    return [pscustomobject]@{ Files = @($files); Directories = @($directories); SecurityDescriptors = @($security) }
}

function Assert-PBManifestMatchesTree {
    param([string]$Root,[object]$Manifest,[switch]$VerifyHashes)
    if ($Manifest.FormatVersion -ne 2 -or [string]::IsNullOrWhiteSpace($Manifest.BackupId) -or
        $null -eq $Manifest.Files -or $null -eq $Manifest.Directories -or $null -eq $Manifest.SecurityDescriptors) {
        throw 'Unsupported or incomplete backup manifest.'
    }
    $expectedFiles = @($Manifest.Files); $expectedDirs = @($Manifest.Directories); $expectedSecurity = @($Manifest.SecurityDescriptors)
    if ($expectedFiles.Count -eq 0) { throw 'Backup manifest contains no data files.' }
    if ([int]$Manifest.FileCount -ne $expectedFiles.Count -or [int]$Manifest.DirectoryCount -ne $expectedDirs.Count) {
        throw 'Backup manifest summary counts do not match its detailed inventory.'
    }
    if ($expectedSecurity.Count -ne ($expectedFiles.Count + $expectedDirs.Count + 1)) { throw 'Backup manifest security descriptor inventory is incomplete.' }
    $fileMap = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $expectedFiles) {
        Assert-PBRelativePath $entry.Path
        if ($entry.Length -lt 0 -or $entry.Sha256 -notmatch '^[A-Fa-f0-9]{64}$' -or $fileMap.ContainsKey($entry.Path)) { throw 'Invalid or duplicate file manifest entry.' }
        $fileMap.Add($entry.Path, $entry)
    }
    $dirSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $expectedDirs) { Assert-PBRelativePath $entry.Path; if (-not $dirSet.Add($entry.Path)) { throw 'Duplicate directory manifest entry.' } }
    $securitySet = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in $expectedSecurity) {
        $key = "$($entry.Kind):$($entry.Path)"
        if ($entry.Kind -notin @('File','Directory') -or [string]::IsNullOrWhiteSpace($entry.Sddl) -or -not $securitySet.Add($key)) { throw 'Invalid or duplicate security descriptor entry.' }
        if ($entry.Path -ne '.') { Assert-PBRelativePath $entry.Path }
        try { $null = [Security.AccessControl.RawSecurityDescriptor]::new([string]$entry.Sddl) }
        catch { throw "Invalid security descriptor in backup manifest: $key" }
    }
    $actual = Get-PBTreeInventory -Root $Root -AllowManifest
    if ($actual.Files.Count -ne $expectedFiles.Count -or $actual.Directories.Count -ne $expectedDirs.Count) { throw 'Backup file or directory count does not match the manifest.' }
    foreach ($file in $actual.Files) {
        if (-not $fileMap.ContainsKey($file.Path)) { throw "Unexpected backup file: $($file.Path)" }
        $expected = $fileMap[$file.Path]
        if ($file.Length -ne [long]$expected.Length) { throw "Backup file size mismatch: $($file.Path)" }
        if ($VerifyHashes -and $file.Sha256 -ne $expected.Sha256) { throw "Backup SHA-256 mismatch: $($file.Path)" }
    }
    foreach ($dir in $actual.Directories) { if (-not $dirSet.Contains($dir.Path)) { throw "Unexpected backup directory: $($dir.Path)" } }
    foreach ($dir in $expectedDirs) { if (-not ($actual.Directories | Where-Object { $_.Path -ieq $dir.Path })) { throw "Missing backup directory: $($dir.Path)" } }
    $requiredSecurity = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $null = $requiredSecurity.Add('Directory:.')
    foreach ($entry in $expectedFiles) { $null = $requiredSecurity.Add("File:$($entry.Path)") }
    foreach ($entry in $expectedDirs) { $null = $requiredSecurity.Add("Directory:$($entry.Path)") }
    if ($securitySet.Count -ne $requiredSecurity.Count) { throw 'Security descriptor inventory does not match the file and directory inventory.' }
    foreach ($key in $requiredSecurity) { if (-not $securitySet.Contains($key)) { throw "Missing security descriptor: $key" } }
    return $true
}

function Get-PBNormalizedAclSignature {
    param([System.Security.AccessControl.GenericAcl]$Acl,[switch]$Discretionary)
    if ($null -eq $Acl) { return '<null-acl>' }
    $entries = [Collections.Generic.List[string]]::new()
    for ($i = 0; $i -lt $Acl.Count; $i++) {
        $ace = $Acl[$i]
        $bytes = [byte[]]::new($ace.BinaryLength)
        $ace.GetBinaryForm($bytes, 0)
        $entries.Add([BitConverter]::ToString($bytes).Replace('-', ''))
    }
    # ACE order is access-control semantics, not presentation. Do not sort or
    # normalize DACL/SACL entries; only SDDL formatting and OS bookkeeping bits
    # are normalized by the descriptor comparator.
    return (@($entries.ToArray()) -join '|')
}
function Test-PBSecurityDescriptorEquivalent {
    param([string]$ExpectedSddl,[string]$ActualSddl)
    $expected = [Security.AccessControl.RawSecurityDescriptor]::new($ExpectedSddl)
    $actual = [Security.AccessControl.RawSecurityDescriptor]::new($ActualSddl)
    if ([string]$expected.Owner -ne [string]$actual.Owner -or
        [string]$expected.Group -ne [string]$actual.Group) { return $false }

    # Windows may set AUTO_INHERITED and DEFAULTED bookkeeping bits while
    # applying a descriptor. Ignore only those metadata bits; compare every
    # other control bit (including ACL-present/protected and RMControlValid).
    $ignoredControlFlags = [int](
        [Security.AccessControl.ControlFlags]::OwnerDefaulted -bor
        [Security.AccessControl.ControlFlags]::GroupDefaulted -bor
        [Security.AccessControl.ControlFlags]::DiscretionaryAclDefaulted -bor
        [Security.AccessControl.ControlFlags]::SystemAclDefaulted -bor
        [Security.AccessControl.ControlFlags]::DiscretionaryAclAutoInherited -bor
        [Security.AccessControl.ControlFlags]::SystemAclAutoInherited
    )
    $expectedFlags = [int]$expected.ControlFlags -band (-bnot $ignoredControlFlags)
    $actualFlags = [int]$actual.ControlFlags -band (-bnot $ignoredControlFlags)
    if ($expectedFlags -ne $actualFlags) { return $false }

    # Resource-manager control data is meaningful only when RMControlValid is set.
    $rmControlValid = [Security.AccessControl.ControlFlags]::RMControlValid
    $expectedRmValid = ($expected.ControlFlags -band $rmControlValid) -ne 0
    $actualRmValid = ($actual.ControlFlags -band $rmControlValid) -ne 0
    if ($expectedRmValid -ne $actualRmValid -or
        ($expectedRmValid -and [int]$expected.ResourceManagerControl -ne [int]$actual.ResourceManagerControl)) { return $false }

    $expectedDacl = Get-PBNormalizedAclSignature -Acl $expected.DiscretionaryAcl -Discretionary
    $actualDacl = Get-PBNormalizedAclSignature -Acl $actual.DiscretionaryAcl -Discretionary
    if ($expectedDacl -cne $actualDacl) { return $false }
    $expectedSacl = Get-PBNormalizedAclSignature -Acl $expected.SystemAcl
    $actualSacl = Get-PBNormalizedAclSignature -Acl $actual.SystemAcl
    return $expectedSacl -ceq $actualSacl
}

function Assert-PBTreeInventoriesEqual {
    param([object]$Expected,[object]$Actual,[string]$Context = 'Tree copy')
    if ($Expected.Files.Count -ne $Actual.Files.Count -or $Expected.Directories.Count -ne $Actual.Directories.Count) {
        throw "$Context file or directory count differs from source."
    }
    $expectedFiles = [Collections.Generic.Dictionary[string,object]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($file in $Expected.Files) { $expectedFiles.Add($file.Path, $file) }
    foreach ($file in $Actual.Files) {
        if (-not $expectedFiles.ContainsKey($file.Path)) { throw "$Context contains unexpected file: $($file.Path)" }
        $source = $expectedFiles[$file.Path]
        if ([long]$source.Length -ne [long]$file.Length -or $source.Sha256 -cne $file.Sha256) {
            throw "$Context file content differs from source: $($file.Path)"
        }
    }
    $expectedDirs = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($dir in $Expected.Directories) { $null = $expectedDirs.Add($dir.Path) }
    foreach ($dir in $Actual.Directories) {
        if (-not $expectedDirs.Contains($dir.Path)) { throw "$Context contains unexpected directory: $($dir.Path)" }
    }
    foreach ($dir in $Expected.Directories) {
        if (-not ($Actual.Directories | Where-Object { $_.Path -ieq $dir.Path })) { throw "$Context is missing directory: $($dir.Path)" }
    }
    return $true
}

function Set-PBSecurityDescriptors {
    param([string]$Root,[object[]]$Descriptors)
    $dirs = @($Descriptors | Where-Object { $_.Kind -eq 'Directory' } | Sort-Object { ($_.Path -split '[\\/]').Count })
    foreach ($entry in $dirs) {
        $target = if ($entry.Path -eq '.') { $Root } else { Join-Path $Root ($entry.Path.Replace('/', [IO.Path]::DirectorySeparatorChar)) }
        if (-not (Test-Path -LiteralPath $target -PathType Container)) { throw "Permission target directory is missing: $($entry.Path)" }
        $acl = Get-Acl -LiteralPath $target -ErrorAction Stop
        $acl.SetSecurityDescriptorSddlForm($entry.Sddl, [Security.AccessControl.AccessControlSections]::All)
        Set-Acl -LiteralPath $target -AclObject $acl -ErrorAction Stop
        $verified = (Get-Acl -LiteralPath $target -ErrorAction Stop).Sddl
        if (-not (Test-PBSecurityDescriptorEquivalent -ExpectedSddl $entry.Sddl -ActualSddl $verified)) {
            $expectedDescriptor = [Security.AccessControl.RawSecurityDescriptor]::new($entry.Sddl)
            $actualDescriptor = [Security.AccessControl.RawSecurityDescriptor]::new($verified)
            $differences = @()
            if ([string]$expectedDescriptor.Owner -cne [string]$actualDescriptor.Owner) { $differences += 'Owner' }
            if ([string]$expectedDescriptor.Group -cne [string]$actualDescriptor.Group) { $differences += 'Group' }
            if ([int]$expectedDescriptor.ControlFlags -ne [int]$actualDescriptor.ControlFlags) { $differences += "ControlFlags($([int]$expectedDescriptor.ControlFlags)->$([int]$actualDescriptor.ControlFlags))" }
            if ((Get-PBNormalizedAclSignature -Acl $expectedDescriptor.DiscretionaryAcl -Discretionary) -cne (Get-PBNormalizedAclSignature -Acl $actualDescriptor.DiscretionaryAcl -Discretionary)) { $differences += 'DACL' }
            if ((Get-PBNormalizedAclSignature -Acl $expectedDescriptor.SystemAcl) -cne (Get-PBNormalizedAclSignature -Acl $actualDescriptor.SystemAcl)) { $differences += 'SACL' }
            if ([int]$expectedDescriptor.ResourceManagerControl -ne [int]$actualDescriptor.ResourceManagerControl) { $differences += 'ResourceManagerControl' }
            throw "Directory security descriptor semantic verification failed: $($entry.Path) [$($differences -join ', ')]"
        }
    }
    foreach ($entry in @($Descriptors | Where-Object { $_.Kind -eq 'File' })) {
        $target = Join-Path $Root ($entry.Path.Replace('/', [IO.Path]::DirectorySeparatorChar))
        if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { throw "Permission target file is missing: $($entry.Path)" }
        $acl = Get-Acl -LiteralPath $target -ErrorAction Stop
        $acl.SetSecurityDescriptorSddlForm($entry.Sddl, [Security.AccessControl.AccessControlSections]::All)
        Set-Acl -LiteralPath $target -AclObject $acl -ErrorAction Stop
        $verified = (Get-Acl -LiteralPath $target -ErrorAction Stop).Sddl
        if (-not (Test-PBSecurityDescriptorEquivalent -ExpectedSddl $entry.Sddl -ActualSddl $verified)) {
            throw "File security descriptor semantic verification failed: $($entry.Path)"
        }
    }
}
Export-ModuleMember -Function Get-PBTreeInventory,Set-PBAppPoolState,Write-PBAtomicJson,Write-PBAuditEvent,Assert-PBManifestMatchesTree,Set-PBSecurityDescriptors,Assert-PBTreeInventoriesEqual,Test-PBSecurityDescriptorEquivalent,Assert-PBRelativePath