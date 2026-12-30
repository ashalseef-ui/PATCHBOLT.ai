using PatchBolt.Core;

namespace PatchBolt.Application;

public sealed class DashboardService(IDeviceReadRepository devices) : IDashboardService
{
    public async Task<DashboardSummary> GetSummaryAsync(CancellationToken cancellationToken)
    {
        var all = await devices.GetDevicesAsync(cancellationToken);
        return new DashboardSummary(all.Count,
            all.Count(x => x.Status.Equals("Compliant", StringComparison.OrdinalIgnoreCase)),
            all.Count(x => x.Status.Equals("Missing patches", StringComparison.OrdinalIgnoreCase)),
            all.Count(x => x.Status.Equals("Failed", StringComparison.OrdinalIgnoreCase)),
            DateTimeOffset.UtcNow);
    }

    public async Task<IReadOnlyList<Device>> GetDevicesAsync(DeviceFilter filter, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(filter);
        var all = await devices.GetDevicesAsync(cancellationToken);
        return all.Where(d => Contains(d.Hostname, filter.Search) || Contains(d.OperatingSystem, filter.Search) ||
                              Contains(d.IpAddress, filter.Search) || Contains(d.Subnet, filter.Search))
            .Where(d => Contains(d.OperatingSystem, filter.OperatingSystem))
            .Where(d => Contains(d.Subnet, filter.Subnet))
            .Where(d => Contains(d.Status, filter.Status))
            .Where(d => Contains(d.IdentityStatus, filter.IdentityStatus))
            .OrderBy(d => d.Hostname, StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private static bool Contains(string value, string? filter) =>
        string.IsNullOrWhiteSpace(filter) || value.Contains(filter.Trim(), StringComparison.OrdinalIgnoreCase);
}
