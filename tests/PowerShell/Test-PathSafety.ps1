$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\..\scripts\PatchBolt.PathSafety.psm1') -Force

function Assert-True([bool] $Condition,[string] $Message) {
    if (-not $Condition) { throw $Message }
}
function Assert-Throws([scriptblock] $Action,[string] $Message) {
    $threw = $false
    try { & $Action } catch { $threw = $true }
    if (-not $threw) { throw $Message }
}

Assert-True (Test-PathOverlap 'C:\PatchBolt' 'C:\PatchBolt') 'Equal paths must overlap.'
Assert-True (Test-PathOverlap 'C:\PatchBolt' 'C:\PatchBolt\Data') 'A parent and child path must overlap.'
Assert-True (Test-PathOverlap 'C:\' 'C:\PatchBolt') 'A filesystem root and descendant must overlap.'
Assert-True (-not (Test-PathOverlap 'C:\PatchBolt\Data' 'C:\PatchBolt\Packages')) 'Sibling paths must not overlap.'
Assert-True ((Get-CanonicalBoundaryPath 'C:\') -eq 'C:\') 'Filesystem root must be preserved.'

$temp = Join-Path ([IO.Path]::GetTempPath()) ('PatchBolt-PathSafety-' + [Guid]::NewGuid().ToString('N'))
$target = Join-Path $temp 'target'
$link = Join-Path $temp 'junction'
try {
    New-Item -ItemType Directory -Path $target -Force | Out-Null
    New-Item -ItemType Junction -Path $link -Target $target -ErrorAction Stop | Out-Null
    Assert-Throws { Assert-NoReparsePointPath -Path (Join-Path $link 'child') } 'A reparse-point ancestor must be rejected.'
    Assert-Throws { Assert-NoReparsePointRoot -Directory $link } 'A reparse-point root must be rejected.'
    $tree = Join-Path $temp 'tree'
    New-Item -ItemType Directory -Path $tree -Force | Out-Null
    New-Item -ItemType Junction -Path (Join-Path $tree 'linked') -Target $target -ErrorAction Stop | Out-Null
    Assert-Throws { Assert-NoReparsePoints -Directory $tree } 'A reparse-point descendant must be rejected.'
}
finally {
    if (Test-Path -LiteralPath $link) { Remove-Item -LiteralPath $link -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue }
}
Write-Host 'PatchBolt path-safety tests passed.'
