using PatchBolt.Core;

namespace PatchBolt.Application;

public sealed class DashboardService(IDeviceReadRepository devices, ILifecycleCatalogReader? lifecycleCatalog = null) : IDashboardService
{
    public async Task<DashboardSummary> GetSummaryAsync(CancellationToken cancellationToken)
    {
        var all = await devices.GetDevicesAsync(null, cancellationToken);
        return new DashboardSummary(all.Count,
            all.Count(x => x.Status.Equals("Compliant", StringComparison.OrdinalIgnoreCase)),
            all.Count(x => x.Status.Equals("Missing patches", StringComparison.OrdinalIgnoreCase)),
            all.Count(x => x.Status.Equals("Failed", StringComparison.OrdinalIgnoreCase)),
            DateTimeOffset.UtcNow);
    }

    public Task<IReadOnlyList<Device>> GetDevicesAsync(DeviceFilter filter, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(filter);
        return AssessLifecycleAsync(filter, cancellationToken);
    }

    private async Task<IReadOnlyList<Device>> AssessLifecycleAsync(DeviceFilter filter, CancellationToken cancellationToken)
    {
        var items = await devices.GetDevicesAsync(filter, cancellationToken);
        var asOf = DateOnly.FromDateTime(DateTime.UtcNow);
        var catalogue = lifecycleCatalog is null ? null : await lifecycleCatalog.GetActiveRecordsAsync(cancellationToken);
        return items.Select(device =>
        {
            var version = device.OperatingSystemVersion;
            var build = System.Text.RegularExpressions.Regex.Match(version, @"\((\d{5})\)").Groups[1].Value;
            if (build.Length == 0 && System.Text.RegularExpressions.Regex.IsMatch(version, @"^\d{5}$"))
                build = version;

            var hasScanFacts = !string.IsNullOrWhiteSpace(device.ScanOperatingSystem);
            var lifecycleOperatingSystem = hasScanFacts ? device.ScanOperatingSystem : device.OperatingSystem;
            var lifecycleBuild = hasScanFacts ? device.ScanBuild : build;
            var assessment = catalogue is not null
                ? LifecycleCatalogAssessmentRules.Assess(lifecycleOperatingSystem, lifecycleBuild, catalogue, asOf)
                    ?? OsLifecycleRules.Assess(lifecycleOperatingSystem,
                        lifecycleOperatingSystem.Contains("Server", StringComparison.OrdinalIgnoreCase) ? "" : lifecycleBuild, asOf)
                : OsLifecycleRules.Assess(lifecycleOperatingSystem,
                    lifecycleOperatingSystem.Contains("Server", StringComparison.OrdinalIgnoreCase) ? "" : lifecycleBuild, asOf);
            return device with
            {
                LifecycleStatus = assessment.Status.ToString(),
                LifecycleSupportEndDate = assessment.SupportEndDate,
                LifecycleMessage = assessment.Message,
                LifecycleEvidence = hasScanFacts
                    ? $"Based on successful {device.ScanMode} endpoint scan {device.LastScanUtc:O}; endpoint OS facts are scan-verified."
                    : "Based on AD-reported OS data; live endpoint verification is pending."
            };
        }).Where(device => string.IsNullOrWhiteSpace(filter.LifecycleStatus) ||
            string.Equals(device.LifecycleStatus, filter.LifecycleStatus.Trim(), StringComparison.OrdinalIgnoreCase)).ToArray();
    }
}
