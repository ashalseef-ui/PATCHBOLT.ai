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

if (-not ('PatchBoltAuditFileAppender' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class PatchBoltAuditFileAppender
{
    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION
    {
        public uint FileAttributes;
        public uint CreationTimeLow, CreationTimeHigh;
        public uint LastAccessTimeLow, LastAccessTimeHigh;
        public uint LastWriteTimeLow, LastWriteTimeHigh;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh, FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh, FileIndexLow;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFile(
        string name, uint access, uint share, IntPtr security, uint creation,
        uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(
        SafeFileHandle handle, out BY_HANDLE_FILE_INFORMATION info);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint GetFinalPathNameByHandle(
        SafeFileHandle handle, StringBuilder path, uint pathLength, uint flags);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetFilePointerEx(
        SafeFileHandle handle, long distance, out long newPosition, uint method);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteFile(
        SafeFileHandle handle, byte[] buffer, uint count, out uint written, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FlushFileBuffers(SafeFileHandle handle);

    public static void Append(string path, string text)
    {
        // GENERIC_WRITE + FILE_SHARE_READ excludes competing writers while this
        // handle is open. OPEN_REPARSE_POINT opens the final object itself.
        using (SafeFileHandle handle = CreateFile(
            path, 0x40000000u, 0x00000001u, IntPtr.Zero, 4u, 0x00200000u, IntPtr.Zero))
        {
            if (handle.IsInvalid)
                throw new IOException("Could not open audit file safely.", new Win32Exception(Marshal.GetLastWin32Error()));

            BY_HANDLE_FILE_INFORMATION info;
            if (!GetFileInformationByHandle(handle, out info))
                throw new IOException("Could not inspect opened audit file.", new Win32Exception(Marshal.GetLastWin32Error()));
            if ((info.FileAttributes & 0x00000400u) != 0)
                throw new IOException("Audit destination may not be a reparse point.");
            if ((info.FileAttributes & 0x00000010u) != 0)
                throw new IOException("Audit destination must be a regular file.");

            // Verify the path resolved by the opened handle, not only the path
            // checked before open. This detects parent-directory redirection
            // or a final-component reparse target before any audit bytes are written.
            StringBuilder resolved = new StringBuilder(32768);
            uint resolvedLength = GetFinalPathNameByHandle(handle, resolved, (uint)resolved.Capacity, 0);
            if (resolvedLength == 0 || resolvedLength >= resolved.Capacity)
                throw new IOException("Could not verify the resolved audit destination.", new Win32Exception(Marshal.GetLastWin32Error()));
            string resolvedPath = resolved.ToString();
            if (resolvedPath.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
                resolvedPath = @"\\" + resolvedPath.Substring(8);
            else if (resolvedPath.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase))
                resolvedPath = resolvedPath.Substring(4);
            string expectedPath = Path.GetFullPath(path);
            if (!string.Equals(Path.GetFullPath(resolvedPath), expectedPath, StringComparison.OrdinalIgnoreCase))
                throw new IOException("Audit destination resolved through a reparse point or unexpected path.");

            long position;
            if (!SetFilePointerEx(handle, 0L, out position, 2u))
                throw new IOException("Could not seek to audit file end.", new Win32Exception(Marshal.GetLastWin32Error()));

            byte[] bytes = new System.Text.UTF8Encoding(false).GetBytes(text);
            int offset = 0;
            while (offset < bytes.Length)
            {
                byte[] remaining = new byte[bytes.Length - offset];
                Buffer.BlockCopy(bytes, offset, remaining, 0, remaining.Length);
                uint written;
                if (!WriteFile(handle, remaining, (uint)remaining.Length, out written, IntPtr.Zero))
                    throw new IOException("Could not append audit event.", new Win32Exception(Marshal.GetLastWin32Error()));
                if (written == 0)
                    throw new IOException("Audit append made no forward progress.");
                offset += (int)written;
            }
            if (!FlushFileBuffers(handle))
                throw new IOException("Could not flush audit event.", new Win32Exception(Marshal.GetLastWin32Error()));
        }
    }
}
'@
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
    # The parent and its ancestors must be protected against untrusted writers.
    # The final audit object is opened with OPEN_REPARSE_POINT, inspected through
    # that handle, and appended through the same handle to close the check/open race.
    Assert-NoReparsePointPath -Path $parent
    [PatchBoltAuditFileAppender]::Append([IO.Path]::GetFullPath($AuditPath), $line + [Environment]::NewLine)
}

function Get-PBSecurityDescriptorSddl([string]$Path) {
    # Read owner/group/DACL through the ordinary FileSystemSecurity path and
    # SACL through -Audit. Keep the sections separate: the -Audit view can
    # materialize inherited DACL ACEs differently on Windows PowerShell 5.1.
    $accessAcl = Get-Acl -LiteralPath $Path -ErrorAction Stop
    $auditAcl = Get-Acl -LiteralPath $Path -Audit -ErrorAction Stop
    $accessRaw = [Security.AccessControl.RawSecurityDescriptor]::new([string]$accessAcl.Sddl)
    $auditRaw = [Security.AccessControl.RawSecurityDescriptor]::new([string]$auditAcl.Sddl)

    $saclMask = [int](
        [Security.AccessControl.ControlFlags]::SystemAclPresent -bor
        [Security.AccessControl.ControlFlags]::SystemAclDefaulted -bor
        [Security.AccessControl.ControlFlags]::SystemAclAutoInheritRequired -bor
        [Security.AccessControl.ControlFlags]::SystemAclAutoInherited -bor
        [Security.AccessControl.ControlFlags]::SystemAclProtected
    )
    $flags = ([int]$accessRaw.ControlFlags -band (-bnot $saclMask)) -bor
             ([int]$auditRaw.ControlFlags -band $saclMask)
    $combined = [Security.AccessControl.RawSecurityDescriptor]::new(
        [Security.AccessControl.ControlFlags]$flags,
        $accessRaw.Owner, $accessRaw.Group, $auditRaw.SystemAcl, $accessRaw.DiscretionaryAcl
    )
    return $combined.GetSddlForm([Security.AccessControl.AccessControlSections]::All)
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
            $sddl = Get-PBSecurityDescriptorSddl -Path $dir.FullName
            if ([string]::IsNullOrWhiteSpace($sddl)) { throw "Could not capture directory security descriptor: $rel" }
            $security += [pscustomobject]@{ Path = $rel; Kind = 'Directory'; Sddl = $sddl }
        }
    }
    foreach ($file in @(Get-ChildItem -LiteralPath $Root -File -Recurse -Force -ErrorAction Stop | Where-Object {
        -not ($AllowManifest -and [string]::Equals($_.DirectoryName, $rootItem.FullName, [StringComparison]::OrdinalIgnoreCase) -and $_.Name -eq '.patchbolt-backup-manifest.json')
    })) {
        if (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Reparse-point file rejected: $($file.FullName)" }
        $rel = Get-PBRelativePath $Root $file.FullName
        $files += [pscustomobject]@{ Path = $rel; Length = [long]$file.Length; Sha256 = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256 -ErrorAction Stop).Hash }
        if ($CaptureSecurity) {
            $sddl = Get-PBSecurityDescriptorSddl -Path $file.FullName
            if ([string]::IsNullOrWhiteSpace($sddl)) { throw "Could not capture file security descriptor: $rel" }
            $security += [pscustomobject]@{ Path = $rel; Kind = 'File'; Sddl = $sddl }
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

function Set-PBSecurityDescriptorSections {
    param([string]$LiteralPath,[string]$Sddl)
    # Apply owner/group/DACL independently from the SACL. Reading a SACL with
    # Get-Acl -Audit and then writing the whole descriptor can cause Windows to
    # recalculate inherited DACL ACEs. Keep the DACL round-trip on the ordinary
    # path and then apply only the audit section to the current descriptor.
    $accessSections = [Security.AccessControl.AccessControlSections]::Owner -bor
        [Security.AccessControl.AccessControlSections]::Group -bor
        [Security.AccessControl.AccessControlSections]::Access
    $accessAcl = Get-Acl -LiteralPath $LiteralPath -ErrorAction Stop
    $accessAcl.SetSecurityDescriptorSddlForm($Sddl, $accessSections)
    Set-Acl -LiteralPath $LiteralPath -AclObject $accessAcl -ErrorAction Stop

    $auditAcl = Get-Acl -LiteralPath $LiteralPath -Audit -ErrorAction Stop
    $auditAcl.SetSecurityDescriptorSddlForm($Sddl, [Security.AccessControl.AccessControlSections]::Audit)
    Set-Acl -LiteralPath $LiteralPath -AclObject $auditAcl -ErrorAction Stop
}

function Set-PBSecurityDescriptors {
    param([string]$Root,[object[]]$Descriptors)
    $dirs = @($Descriptors | Where-Object { $_.Kind -eq 'Directory' } | Sort-Object { ($_.Path -split '[\\/]').Count })
    foreach ($entry in $dirs) {
        $target = if ($entry.Path -eq '.') { $Root } else { Join-Path $Root ($entry.Path.Replace('/', [IO.Path]::DirectorySeparatorChar)) }
        if (-not (Test-Path -LiteralPath $target -PathType Container)) { throw "Permission target directory is missing: $($entry.Path)" }
        Set-PBSecurityDescriptorSections -LiteralPath $target -Sddl $entry.Sddl
        $verified = Get-PBSecurityDescriptorSddl -Path $target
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
            throw "Directory security descriptor semantic verification failed: $($entry.Path) [$($differences -join ', ')]. Expected SDDL: $($entry.Sddl). Actual SDDL: $verified"
        }
    }
    foreach ($entry in @($Descriptors | Where-Object { $_.Kind -eq 'File' })) {
        $target = Join-Path $Root ($entry.Path.Replace('/', [IO.Path]::DirectorySeparatorChar))
        if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { throw "Permission target file is missing: $($entry.Path)" }
        Set-PBSecurityDescriptorSections -LiteralPath $target -Sddl $entry.Sddl
        $verified = Get-PBSecurityDescriptorSddl -Path $target
        if (-not (Test-PBSecurityDescriptorEquivalent -ExpectedSddl $entry.Sddl -ActualSddl $verified)) {
            throw "File security descriptor semantic verification failed: $($entry.Path). Expected SDDL: $($entry.Sddl). Actual SDDL: $verified"
        }
    }
}
Export-ModuleMember -Function Get-PBTreeInventory,Set-PBAppPoolState,Write-PBAtomicJson,Write-PBAuditEvent,Assert-PBManifestMatchesTree,Set-PBSecurityDescriptors,Assert-PBTreeInventoriesEqual,Test-PBSecurityDescriptorEquivalent,Assert-PBRelativePath