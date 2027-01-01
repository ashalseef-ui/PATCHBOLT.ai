[CmdletBinding()]
param()

# Fixed, read-only Windows Update scan payload for PatchBolt.
# The central worker must refresh the Microsoft lifecycle catalogue before
# invoking this script. This script never changes endpoint policy or services.
$ErrorActionPreference = 'Stop'
$scanMode = if (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'offline.flag') -PathType Leaf) { 'Offline' } else { 'Online' }
$collectedUtc = [DateTime]::UtcNow.ToString('o')
$policy = $null

function Get-UpdatePolicySnapshot {
    $wuPath = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $auPath = Join-Path $wuPath 'AU'
    $wu = Get-ItemProperty -LiteralPath $wuPath -ErrorAction SilentlyContinue
    $au = Get-ItemProperty -LiteralPath $auPath -ErrorAction SilentlyContinue
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='wuauserv'" -ErrorAction Stop
    $startValue = $null
    try {
        $startValue = (Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\wuauserv' -ErrorAction Stop).Start
    } catch { }

    $identityName = 'unknown'
    $elevated = $false
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $identityName = $identity.Name
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        $elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { }

    $useWsus = ($null -ne $au -and $null -ne $au.UseWUServer -and [int]$au.UseWUServer -eq 1)
    $accessDisabled = ($null -ne $wu -and $null -ne $wu.DisableWindowsUpdateAccess -and [int]$wu.DisableWindowsUpdateAccess -eq 1)
    $automaticUpdatesDisabled = ($null -ne $au -and $null -ne $au.NoAutoUpdate -and [int]$au.NoAutoUpdate -eq 1)
    $restricted = $accessDisabled -or $startValue -eq 4
    $status = if ($restricted) {
        'Restricted'
    } elseif ($useWsus) {
        'Managed source configured'
    } elseif ($automaticUpdatesDisabled) {
        'Automatic updates disabled'
    } else {
        'No explicit restriction detected'
    }

    return [ordered]@{
        status = $status
        serviceState = [string]$service.State
        serviceStartMode = [string]$service.StartMode
        useWsus = [bool]$useWsus
        executionIdentity = $identityName
        executionTokenElevated = [bool]$elevated
        automaticUpdatesDisabled = [bool]$automaticUpdatesDisabled
        windowsUpdateAccessDisabled = [bool]$accessDisabled
    }
}

function Get-MissingUpdates {
    $session = New-Object -ComObject Microsoft.Update.Session
    $searcher = $session.CreateUpdateSearcher()

    if ($scanMode -eq 'Offline') {
        $cabPath = Join-Path $PSScriptRoot 'wsusscn2.cab'
        if (-not (Test-Path -LiteralPath $cabPath -PathType Leaf)) {
            throw 'Offline scan requested but wsusscn2.cab is missing from the scan directory.'
        }

        $manager = New-Object -ComObject Microsoft.Update.ServiceManager
        $service = $null
        try {
            $service = $manager.AddScanPackageService('PatchBolt Offline Scan', $cabPath, 1)
            $searcher.ServerSelection = 3
            $searcher.ServiceID = $service.ServiceID
            $result = $searcher.Search("IsInstalled=0 and Type='Software'")
        } finally {
            if ($null -ne $service) {
                try { $manager.RemoveService($service.ServiceID) } catch { }
            }
        }
    } else {
        # Respect the endpoint's configured/default update source (including WSUS).
        $searcher.ServerSelection = 0
        $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    }

    if ($result.ResultCode -ne 2) {
        throw "Windows Update search did not complete successfully (result code $($result.ResultCode))."
    }

    $updates = @(
        foreach ($update in $result.Updates) {
            $knowledgeBase = (@($update.KBArticleIDs) | ForEach-Object { "KB$_" }) -join ','
            $updateId = [string]$update.Identity.UpdateID
            $revisionNumber = [int]$update.Identity.RevisionNumber
            if ($updateId -notmatch '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}
        }
    )
    return ,$updates
}

try {
    $computer = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $edition = 'Unknown'
    try {
        $edition = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).EditionID
    } catch { }

    if ([string]$operatingSystem.BuildNumber -notmatch '^\d+$') {
        throw 'Windows returned an invalid operating-system build number.'
    }

    $processorArchitectures = @(
        Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop |
            ForEach-Object { [int]$_.Architecture } |
            Select-Object -Unique
    )
    if ($processorArchitectures.Count -ne 1) {
        throw 'Windows processor architecture is missing or inconsistent.'
    }
    $architecture = switch ($processorArchitectures[0]) {
        0 { 'x86' }
        9 { 'x64' }
        12 { 'ARM64' }
        default { throw "Unsupported Windows processor architecture code: $($processorArchitectures[0])." }
    }

    $policy = Get-UpdatePolicySnapshot
    $updates = Get-MissingUpdates
    $ipAddresses = @()
    $subnets = @()
    try {
        foreach ($configuration in (Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop)) {
            foreach ($index in 0..([Math]::Max(0, @($configuration.IPAddress).Count - 1))) {
                if ($index -ge @($configuration.IPAddress).Count) { continue }
                $address = [string]$configuration.IPAddress[$index]
                if ($address -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { continue }
                $ipAddresses += $address
                if ($index -lt @($configuration.IPSubnet).Count) {
                    $mask = [Net.IPAddress]::Parse([string]$configuration.IPSubnet[$index]).GetAddressBytes()
                    $prefix = 0
                    foreach ($octet in $mask) {
                        $bits = [Convert]::ToString($octet, 2)
                        $prefix += ($bits.ToCharArray() | Where-Object { $_ -eq '1' }).Count
                    }
                    $ipBytes = ([Net.IPAddress]::Parse($address)).GetAddressBytes()
                    $networkBytes = for ($part = 0; $part -lt 4; $part++) { $ipBytes[$part] -band $mask[$part] }
                    $subnets += "$($networkBytes -join '.')/$prefix"
                }
            }
        }
    } catch { }

    $loggedOnUser = ''
    try { $loggedOnUser = [string]$computer.UserName } catch { }

    $payload = [ordered]@{
        schemaVersion = 3
        ok = $true
        computerName = [string]$env:COMPUTERNAME
        domain = [string]$computer.Domain
        os = [string]$operatingSystem.Caption
        edition = $edition
        version = [string]$operatingSystem.Version
        build = [string]$operatingSystem.BuildNumber
        architecture = $architecture
        scanMode = $scanMode
        collectedUtc = $collectedUtc
        pending = $false
        ip = (@($ipAddresses | Select-Object -Unique) -join ', ')
        subnet = (@($subnets | Select-Object -Unique) -join ', ')
        loggeduser = $loggedOnUser
        updates = $updates
        updatePolicy = $policy
    }

    try {
        $pendingReboot = $false
        $rebootPaths = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
        )
        foreach ($path in $rebootPaths) {
            if (Test-Path -LiteralPath $path) { $pendingReboot = $true }
        }
        $sessionManager = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
        if ($null -ne $sessionManager.PendingFileRenameOperations) { $pendingReboot = $true }
        $payload.pending = $pendingReboot
    } catch { }

    $json = ConvertTo-Json -InputObject $payload -Depth 6 -Compress
    [Console]::Out.WriteLine($json)
} catch {
    $failure = [ordered]@{
        schemaVersion = 3
        ok = $false
        error = $_.Exception.Message
        scanMode = $scanMode
        collectedUtc = $collectedUtc
    }
    [Console]::Out.WriteLine((ConvertTo-Json -InputObject $failure -Depth 3 -Compress))
    exit 1
}
 -or $revisionNumber -lt 1) {
                throw 'Windows Update returned an invalid update identity or revision number.'
            }
            [ordered]@{
                kb = $knowledgeBase
                title = [string]$update.Title
                severity = [string]$update.MsrcSeverity
                updateId = $updateId.ToLowerInvariant()
                revisionNumber = $revisionNumber
            }
        }
    )
    return ,$updates
}

try {
    $computer = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $operatingSystem = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
    $edition = 'Unknown'
    try {
        $edition = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction Stop).EditionID
    } catch { }

    if ([string]$operatingSystem.BuildNumber -notmatch '^\d+$') {
        throw 'Windows returned an invalid operating-system build number.'
    }

    $processorArchitectures = @(
        Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop |
            ForEach-Object { [int]$_.Architecture } |
            Select-Object -Unique
    )
    if ($processorArchitectures.Count -ne 1) {
        throw 'Windows processor architecture is missing or inconsistent.'
    }
    $architecture = switch ($processorArchitectures[0]) {
        0 { 'x86' }
        9 { 'x64' }
        12 { 'ARM64' }
        default { throw "Unsupported Windows processor architecture code: $($processorArchitectures[0])." }
    }

    $policy = Get-UpdatePolicySnapshot
    $updates = Get-MissingUpdates
    $ipAddresses = @()
    $subnets = @()
    try {
        foreach ($configuration in (Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' -ErrorAction Stop)) {
            foreach ($index in 0..([Math]::Max(0, @($configuration.IPAddress).Count - 1))) {
                if ($index -ge @($configuration.IPAddress).Count) { continue }
                $address = [string]$configuration.IPAddress[$index]
                if ($address -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { continue }
                $ipAddresses += $address
                if ($index -lt @($configuration.IPSubnet).Count) {
                    $mask = [Net.IPAddress]::Parse([string]$configuration.IPSubnet[$index]).GetAddressBytes()
                    $prefix = 0
                    foreach ($octet in $mask) {
                        $bits = [Convert]::ToString($octet, 2)
                        $prefix += ($bits.ToCharArray() | Where-Object { $_ -eq '1' }).Count
                    }
                    $ipBytes = ([Net.IPAddress]::Parse($address)).GetAddressBytes()
                    $networkBytes = for ($part = 0; $part -lt 4; $part++) { $ipBytes[$part] -band $mask[$part] }
                    $subnets += "$($networkBytes -join '.')/$prefix"
                }
            }
        }
    } catch { }

    $loggedOnUser = ''
    try { $loggedOnUser = [string]$computer.UserName } catch { }

    $payload = [ordered]@{
        schemaVersion = 2
        ok = $true
        computerName = [string]$env:COMPUTERNAME
        domain = [string]$computer.Domain
        os = [string]$operatingSystem.Caption
        edition = $edition
        version = [string]$operatingSystem.Version
        build = [string]$operatingSystem.BuildNumber
        architecture = $architecture
        scanMode = $scanMode
        collectedUtc = $collectedUtc
        pending = $false
        ip = (@($ipAddresses | Select-Object -Unique) -join ', ')
        subnet = (@($subnets | Select-Object -Unique) -join ', ')
        loggeduser = $loggedOnUser
        updates = $updates
        updatePolicy = $policy
    }

    try {
        $pendingReboot = $false
        $rebootPaths = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending',
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
        )
        foreach ($path in $rebootPaths) {
            if (Test-Path -LiteralPath $path) { $pendingReboot = $true }
        }
        $sessionManager = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue
        if ($null -ne $sessionManager.PendingFileRenameOperations) { $pendingReboot = $true }
        $payload.pending = $pendingReboot
    } catch { }

    $json = ConvertTo-Json -InputObject $payload -Depth 6 -Compress
    [Console]::Out.WriteLine($json)
} catch {
    $failure = [ordered]@{
        schemaVersion = 2
        ok = $false
        error = $_.Exception.Message
        scanMode = $scanMode
        collectedUtc = $collectedUtc
    }
    [Console]::Out.WriteLine((ConvertTo-Json -InputObject $failure -Depth 3 -Compress))
    exit 1
}
