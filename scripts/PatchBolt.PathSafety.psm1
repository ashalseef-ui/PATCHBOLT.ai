function Get-CanonicalBoundaryPath {
    param([Parameter(Mandatory)][string] $Path)
    $full = [IO.Path]::GetFullPath($Path)
    $root = [IO.Path]::GetPathRoot($full)
    if (-not [string]::IsNullOrEmpty($root) -and
        [string]::Equals($full, $root, [StringComparison]::OrdinalIgnoreCase)) { return $root }
    return $full.TrimEnd([char[]]@('\', '/'))
}

function Test-PathOverlap {
    param([Parameter(Mandatory)][string] $First,[Parameter(Mandatory)][string] $Second)
    $firstPath = Get-CanonicalBoundaryPath $First
    $secondPath = Get-CanonicalBoundaryPath $Second
    $firstPrefix = if ($firstPath.EndsWith('\') -or $firstPath.EndsWith('/')) { $firstPath } else { $firstPath + '\' }
    $secondPrefix = if ($secondPath.EndsWith('\') -or $secondPath.EndsWith('/')) { $secondPath } else { $secondPath + '\' }
    return ([string]::Equals($firstPath,$secondPath,[StringComparison]::OrdinalIgnoreCase) -or
        $firstPath.StartsWith($secondPrefix,[StringComparison]::OrdinalIgnoreCase) -or
        $secondPath.StartsWith($firstPrefix,[StringComparison]::OrdinalIgnoreCase))
}

function Assert-NoReparsePointPath {
    param([Parameter(Mandatory)][string] $Path)
    $current = [IO.Path]::GetFullPath($Path)
    while (-not [string]::IsNullOrWhiteSpace($current)) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Path or an ancestor is a reparse point: $($item.FullName)"
            }
        }
        $parent = Split-Path -Path $current -Parent
        if ([string]::IsNullOrWhiteSpace($parent) -or
            [string]::Equals($parent,$current,[StringComparison]::OrdinalIgnoreCase)) { break }
        $current = $parent
    }
}

function Assert-NoReparsePoints {
    param([Parameter(Mandatory)][string] $Directory)
    $rootItem = Get-Item -LiteralPath $Directory -Force -ErrorAction Stop
    if (($rootItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Directory root is a reparse point: $($rootItem.FullName)"
    }
    $reparsePoint = Get-ChildItem -LiteralPath $Directory -Force -Recurse -ErrorAction Stop |
        Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 } |
        Select-Object -First 1
    if ($null -ne $reparsePoint) { throw "Directory contains a reparse point: $($reparsePoint.FullName)" }
}

function Assert-NoReparsePointRoot {
    param([Parameter(Mandatory)][string] $Directory)
    if (Test-Path -LiteralPath $Directory) {
        $item = Get-Item -LiteralPath $Directory -Force -ErrorAction Stop
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Path root is a reparse point: $($item.FullName)"
        }
    }
}

Export-ModuleMember -Function Get-CanonicalBoundaryPath,Test-PathOverlap,Assert-NoReparsePointPath,Assert-NoReparsePoints,Assert-NoReparsePointRoot
