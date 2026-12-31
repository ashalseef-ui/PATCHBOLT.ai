[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $SiteName,
    [Parameter(Mandatory)] [string] $AppPoolName,
    [Parameter(Mandatory)] [string] $ApplicationRoot,
    [Parameter(Mandatory)] [string] $DataRoot,
    [Parameter(Mandatory)] [string] $PackageRoot,
    [string] $ReadinessUrl
)

# Read-only host acceptance report. This script does not change IIS, ACLs,
# certificates, application settings, firewall rules or endpoint configuration.
$ErrorActionPreference = 'Stop'
Import-Module WebAdministration

function Get-NormalizedPath([string] $Path) {
    if ([string]::IsNullOrWhiteSpace($Path) -or -not [IO.Path]::IsPathRooted($Path)) {
        throw "Path must be a non-empty absolute filesystem path."
    }

    $fullPath = [IO.Path]::GetFullPath($Path)
    $rootPath = [IO.Path]::GetPathRoot($fullPath)
    if ($fullPath.Length -gt $rootPath.Length) {
        return $fullPath.TrimEnd('\')
    }

    return $rootPath
}

function Test-OutsidePath([string] $Candidate, [string] $Boundary) {
    $candidatePath = Get-NormalizedPath $Candidate
    $boundaryPath = Get-NormalizedPath $Boundary
    $boundaryPrefix = if ($boundaryPath.EndsWith('\', [StringComparison]::Ordinal)) {
        $boundaryPath
    }
    else {
        $boundaryPath + '\'
    }

    return -not (
        [string]::Equals($candidatePath, $boundaryPath, [StringComparison]::OrdinalIgnoreCase) -or
        $candidatePath.StartsWith($boundaryPrefix, [StringComparison]::OrdinalIgnoreCase)
    )
}

function Get-DirectoryAclSummary([string] $Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) {
        return [pscustomobject]@{ Exists = $false; AclEntries = @() }
    }

    $acl = Get-Acl -LiteralPath $Path
    $entries = @($acl.Access | ForEach-Object {
        [pscustomobject]@{
            Identity = $_.IdentityReference.Value
            Rights = $_.FileSystemRights.ToString()
            Type = $_.AccessControlType.ToString()
            Inherited = [bool]$_.IsInherited
        }
    })
    return [pscustomobject]@{ Exists = $true; Owner = $acl.Owner; AclEntries = $entries }
}

$site = Get-Website -Name $SiteName -ErrorAction Stop
$pool = Get-Item -Path ("IIS:\AppPools\{0}" -f $AppPoolName) -ErrorAction Stop
$bindings = @(Get-WebBinding -Name $SiteName -ErrorAction Stop | ForEach-Object {
    [pscustomobject]@{
        Protocol = $_.protocol
        BindingInformation = $_.bindingInformation
        SslFlags = $_.sslFlags
        CertificateCheck = if ($_.protocol -eq 'https') { 'Inspect certificate store and client trust separately' } else { 'Not applicable' }
    }
})

$windowsAuth = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $SiteName -Filter 'system.webServer/security/authentication/windowsAuthentication' -Name 'enabled'
$anonymousAuth = Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Location $SiteName -Filter 'system.webServer/security/authentication/anonymousAuthentication' -Name 'enabled'

$appPath = Get-NormalizedPath $ApplicationRoot
$dataPath = Get-NormalizedPath $DataRoot
$packagePath = Get-NormalizedPath $PackageRoot
$sitePhysicalPath = Get-NormalizedPath ([Environment]::ExpandEnvironmentVariables([string]$site.PhysicalPath))
$pathChecks = [pscustomobject]@{
    ApplicationRootExists = Test-Path -LiteralPath $appPath -PathType Container
    SitePhysicalPathMatchesApplicationRoot = [string]::Equals($sitePhysicalPath, $appPath, [StringComparison]::OrdinalIgnoreCase)
    DataRootExists = Test-Path -LiteralPath $dataPath -PathType Container
    PackageRootExists = Test-Path -LiteralPath $packagePath -PathType Container
    DataOutsideApplicationRoot = Test-OutsidePath $dataPath $appPath
    PackagesOutsideApplicationRoot = Test-OutsidePath $packagePath $appPath
    DataAndPackagesSeparate = (Test-OutsidePath $dataPath $packagePath) -and (Test-OutsidePath $packagePath $dataPath)
}

$readiness = 'Not requested'
if (-not [string]::IsNullOrWhiteSpace($ReadinessUrl)) {
    try {
        $readinessUri = [Uri]$ReadinessUrl
        if (-not $readinessUri.IsAbsoluteUri -or $readinessUri.Scheme -ne 'https' -or
            -not [string]::IsNullOrEmpty($readinessUri.UserInfo)) {
            throw 'Readiness URL must be an absolute HTTPS URL without embedded credentials.'
        }

        # The readiness endpoint is anonymous by design. Never forward the
        # administrator's Windows credentials, and never follow redirects.
        $response = Invoke-WebRequest -Uri $readinessUri -Method Get -TimeoutSec 15 -MaximumRedirection 0 -UseBasicParsing
        $readiness = "HTTP $([int]$response.StatusCode)"
    }
    catch {
        $readiness = 'Failed: ' + $_.Exception.GetType().Name
    }
}

$result = [pscustomobject]@{
    GeneratedUtc = (Get-Date).ToUniversalTime().ToString('o')
    Host = $env:COMPUTERNAME
    Site = [pscustomobject]@{ Name = $site.Name; State = $site.State; PhysicalPath = $site.PhysicalPath }
    ApplicationPool = [pscustomobject]@{
        Name = $AppPoolName
        State = (Get-WebAppPoolState -Name $AppPoolName).Value
        IdentityType = $pool.processModel.identityType.ToString()
        UserNameConfigured = -not [string]::IsNullOrWhiteSpace([string]$pool.processModel.userName)
        # Passwords and secret configuration are deliberately never read or emitted.
    }
    Bindings = $bindings
    Authentication = [pscustomobject]@{
        WindowsAuthenticationEnabled = [bool]$windowsAuth.Value
        AnonymousAuthenticationEnabled = [bool]$anonymousAuth.Value
        Note = 'Site-level values only. Verify health/readiness route exceptions and effective inherited configuration separately.'
    }
    Paths = $pathChecks
    Acl = [pscustomobject]@{
        ApplicationRoot = Get-DirectoryAclSummary $appPath
        DataRoot = Get-DirectoryAclSummary $dataPath
        PackageRoot = Get-DirectoryAclSummary $packagePath
    }
    ReadinessProbe = $readiness
    Limitations = @(
        'Read-only configuration inspection; no settings or permissions were changed.',
        'Does not prove client trust, certificate private-key permissions, effective nested AD group membership, firewall reachability or EDR/XDR approval.',
        'ACL entries are evidence for manual review, not an automatic least-privilege verdict.',
        'Readiness probe requires HTTPS, sends no Windows credentials and does not follow redirects.',
        'The configured IIS physical path is compared with ApplicationRoot; a mismatch requires operator review.',
        'Health endpoint response is recorded by status only; response bodies and credentials are not emitted.'
    )
}
$result | ConvertTo-Json -Depth 8
