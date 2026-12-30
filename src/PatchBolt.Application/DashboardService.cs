using PatchBolt.Core;

namespace PatchBolt.Application;

public sealed class DashboardService(IDeviceReadRepository devices) : IDashboardService
{
    public async Task<DashboardSummary> GetSummaryAsync(CancellationToken cancellationToken)
    {
        var all = await devices.GetDevicesAsync(cancellationToken);
        return new DashboardSummary(
            all.Count,
            all.Count(x => x.Status.Equals("Compliant", StringComparison.OrdinalIgnoreCase)),
            all.Count(x => x.Status.Equals("Missing patches", StringComparison.OrdinalIgnoreCase)),
            all.Count(x => x.Status.Equals("Failed", StringComparison.OrdinalIgnoreCase)),
            DateTimeOffset.UtcNow);
    }

    public Task<IReadOnlyList<Device>> GetDevicesAsync(CancellationToken cancellationToken) =>
        devices.GetDevicesAsync(cancellationToken);
}
