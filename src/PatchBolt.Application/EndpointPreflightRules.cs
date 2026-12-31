namespace PatchBolt.Application;

public enum EndpointOperatingRole
{
    Workstation,
    MemberServer,
    DomainController,
    Unknown
}

public enum EndpointPreflightDisposition
{
    Ready,
    Skipped,
    Blocked
}

public sealed record EndpointPreflightFacts(
    EndpointOperatingRole OperatingRole,
    long FreeSystemDriveBytes,
    long SelectedPackageBytes,
    bool PendingReboot,
    bool OnBattery,
    IReadOnlyList<string> DisabledRequiredServices,
    IReadOnlyList<string> BusyServicingProcesses,
    string? OperatingSystem = null);

public sealed record EndpointPreflightResult(
    EndpointPreflightDisposition Disposition,
    string Code,
    string Message,
    long RequiredFreeBytes);

public static class EndpointPreflightRules
{
    public const long AdditionalFreeSpaceBytes = 2L * 1024 * 1024 * 1024;
    public const long PackageMultiplier = 3;

    public static EndpointPreflightResult Evaluate(EndpointPreflightFacts facts)
    {
        ArgumentNullException.ThrowIfNull(facts);
        ArgumentNullException.ThrowIfNull(facts.DisabledRequiredServices);
        ArgumentNullException.ThrowIfNull(facts.BusyServicingProcesses);

        var operatingSystem = facts.OperatingSystem?.Trim();
        if (string.IsNullOrWhiteSpace(operatingSystem) ||
            operatingSystem.Contains("Server", StringComparison.OrdinalIgnoreCase) ||
            operatingSystem.Contains("multi-session", StringComparison.OrdinalIgnoreCase) ||
            operatingSystem.Contains("Virtual Desktops", StringComparison.OrdinalIgnoreCase))
            return Blocked("ProtectedEndpointOsType",
                "OS type is missing or identifies a server, multi-session or virtual-desktop system. Workstation-only deployment is required by default.");

        if (facts.OperatingRole != EndpointOperatingRole.Workstation)
            return Blocked("ProtectedEndpointRole",
                "Endpoint role is a server, domain controller or unknown. Workstation-only deployment is required by default.");

        if (facts.PendingReboot)
            return Skipped("PendingReboot", "A restart is already pending. Restart and recheck the endpoint before deployment.");

        if (facts.OnBattery)
            return Skipped("OnBattery", "The endpoint is on battery power. Connect AC power before deployment.");

        if (facts.DisabledRequiredServices.Count > 0)
            return Blocked("RequiredServiceDisabled",
                "Required Windows Update services are disabled: " +
                string.Join(", ", facts.DisabledRequiredServices.Distinct(StringComparer.OrdinalIgnoreCase).Order()));

        if (facts.BusyServicingProcesses.Count > 0)
            return Skipped("ServicingBusy",
                "Windows servicing is active: " +
                string.Join(", ", facts.BusyServicingProcesses.Distinct(StringComparer.OrdinalIgnoreCase).Order()));

        if (facts.SelectedPackageBytes <= 0 || facts.FreeSystemDriveBytes < 0)
            return Blocked("InvalidCapacity", "Package size or reported free disk space is invalid.");

        long required;
        try
        {
            required = checked(facts.SelectedPackageBytes * PackageMultiplier + AdditionalFreeSpaceBytes);
        }
        catch (OverflowException)
        {
            return Blocked("CapacityOverflow", "Required free-space calculation exceeded the supported numeric range.");
        }

        if (facts.FreeSystemDriveBytes < required)
            return new EndpointPreflightResult(EndpointPreflightDisposition.Blocked,
                "InsufficientDiskSpace",
                $"Insufficient system-drive space. Required: {required} bytes; available: {facts.FreeSystemDriveBytes} bytes.",
                required);

        return new EndpointPreflightResult(EndpointPreflightDisposition.Ready,
            "Ready", "Endpoint passed the current deployment preflight rules.", required);
    }

    private static EndpointPreflightResult Skipped(string code, string message) =>
        new(EndpointPreflightDisposition.Skipped, code, message, 0);

    private static EndpointPreflightResult Blocked(string code, string message) =>
        new(EndpointPreflightDisposition.Blocked, code, message, 0);
}
