using PatchBolt.Core;

namespace PatchBolt.Application;

public interface IDeviceReadRepository
{
    Task<IReadOnlyList<Device>> GetDevicesAsync(DeviceFilter? filter, CancellationToken cancellationToken);
}

public sealed record DeviceFilter(string? Search = null, string? OperatingSystem = null, string? Subnet = null, string? Status = null, string? IdentityStatus = null, string? ScanState = null, string? ScanAge = null, string? Role = null);

public interface IDashboardService
{
    Task<DashboardSummary> GetSummaryAsync(CancellationToken cancellationToken);
    Task<IReadOnlyList<Device>> GetDevicesAsync(DeviceFilter filter, CancellationToken cancellationToken);
}

public interface IAuditWriter
{
    Task WriteAsync(string actor, string action, string outcome, CancellationToken cancellationToken);
}
