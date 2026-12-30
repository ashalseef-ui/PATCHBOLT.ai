namespace PatchBolt.Infrastructure;

/// <summary>
/// Fixed PowerShell 5.1-compatible, read-only probe payload. It collects endpoint-local
/// identity facts only; it does not create files, tasks, services, registry values or policy changes.
/// The remote transport is responsible for temporary staging and verified cleanup.
/// </summary>
public static class PowerShellEndpointIdentityProbeScript
{
    public static string Create() => """
        $ErrorActionPreference = 'Stop'
        $computerName = [string]$env:COMPUTERNAME
        $domain = ''
        $hardwareUuid = ''
        $machineGuid = ''

        try {
            $domain = [string](Get-WmiObject -Class Win32_ComputerSystem -ErrorAction Stop).Domain
        } catch { }

        try {
            $hardwareUuid = [string](Get-WmiObject -Class Win32_ComputerSystemProduct -ErrorAction Stop).UUID
        } catch { }

        try {
            $machineGuid = [string](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography' -ErrorAction Stop).MachineGuid
        } catch { }

        [ordered]@{
            schemaVersion = 1
            computerName = $computerName
            domain = $domain
            hardwareUuid = $hardwareUuid
            machineGuid = $machineGuid
            collectedUtc = [DateTime]::UtcNow.ToString('o')
        } | ConvertTo-Json -Compress -Depth 2
        """;
}
