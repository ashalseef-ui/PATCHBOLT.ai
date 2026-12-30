using PatchBolt.Core;

namespace PatchBolt.Application;

public sealed class DashboardService(IDeviceReadRepository devices) : IDashboardService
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
        return devices.GetDevicesAsync(filter, cancellationToken);
    }
}
