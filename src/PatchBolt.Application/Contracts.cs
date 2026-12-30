using PatchBolt.Core;

namespace PatchBolt.Application;

public interface IDeviceReadRepository
{
    Task<IReadOnlyList<Device>> GetDevicesAsync(CancellationToken cancellationToken);
}

public interface IDashboardService
{
    Task<DashboardSummary> GetSummaryAsync(CancellationToken cancellationToken);
    Task<IReadOnlyList<Device>> GetDevicesAsync(CancellationToken cancellationToken);
}

public interface IAuditWriter
{
    Task WriteAsync(string actor, string action, string outcome, CancellationToken cancellationToken);
}
