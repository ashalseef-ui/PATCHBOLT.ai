[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $AppPoolName,
    [Parameter(Mandatory)] [string] $DataDirectory,
    [Parameter(Mandatory)] [string] $BackupRoot
)

$ErrorActionPreference = 'Stop'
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
                throw "Backup path or an ancestor is a reparse point: $($item.FullName)"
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

function Assert-NoReparsePoints {
    param([Parameter(Mandatory)][string] $Directory)

    $rootItem = Get-Item -LiteralPath $Directory -Force -ErrorAction Stop
    if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Backup source/destination root is a reparse point: $($rootItem.FullName)"
    }

    $reparsePoint = Get-ChildItem -LiteralPath $Directory -Force -Recurse |
        Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 } |
        Select-Object -First 1
    if ($null -ne $reparsePoint) {
        throw "Backup source/destination contains a reparse point: $($reparsePoint.FullName)"
    }
}

$data = [IO.Path]::GetFullPath($DataDirectory)
$root = [IO.Path]::GetFullPath($BackupRoot)
if (-not (Test-Path -LiteralPath $data -PathType Container)) {
    throw "PatchBolt data directory does not exist: $data"
}
if (Test-PathOverlap -First $root -Second $data) {
    throw 'Backup root and live data directory must not contain one another.'
}
Assert-NoReparsePointPath -Path $data
Assert-NoReparsePointPath -Path $root
Assert-NoReparsePoints -Directory $data

New-Item -ItemType Directory -Path $root -Force | Out-Null
Assert-NoReparsePointPath -Path $root
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$destination = Join-Path $root "PatchBolt-$stamp"
if (Test-Path -LiteralPath $destination) {
    throw "Backup destination already exists; choose a new backup root or retry after the current backup completes: $destination"
}
New-Item -ItemType Directory -Path $destination -ErrorAction Stop | Out-Null

$poolStarted = $false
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

    & robocopy.exe $data $destination /E /COPY:DAT /DCOPY:DAT /R:2 /W:5 /XJ /NP
    if ($LASTEXITCODE -ge 8) { throw "Robocopy backup failed with exit code $LASTEXITCODE." }
    Assert-NoReparsePoints -Directory $destination

    $files = Get-ChildItem -LiteralPath $destination -File -Recurse -Force |
        ForEach-Object {
            [pscustomobject]@{
                Path = $_.FullName.Substring($destination.TrimEnd('\').Length + 1)
                Length = $_.Length
                Sha256 = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
            }
        }
    $manifest = [pscustomobject]@{
        FormatVersion = 1
        CreatedUtc = [DateTime]::UtcNow.ToString('O')
        SourceDirectory = $data
        Files = @($files)
    }
    $manifestTemp = Join-Path $destination '.patchbolt-backup-manifest.json.tmp'
    $manifestPath = Join-Path $destination '.patchbolt-backup-manifest.json'
    $manifest | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $manifestTemp -Encoding UTF8
    Move-Item -LiteralPath $manifestTemp -Destination $manifestPath -ErrorAction Stop
    Write-Output "Backup completed and hashed: $destination"
}
finally {
    if ($poolStarted) {
        Start-WebAppPool -Name $AppPoolName
        $deadline = (Get-Date).AddMinutes(2)
        do {
            Start-Sleep -Seconds 2
            $state = (Get-WebAppPoolState -Name $AppPoolName).Value
        } while ($state -ne 'Started' -and (Get-Date) -lt $deadline)
        if ($state -ne 'Started') { throw "IIS application pool '$AppPoolName' did not restart." }
    }
}
