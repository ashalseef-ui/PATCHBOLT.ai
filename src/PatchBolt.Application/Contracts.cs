using PatchBolt.Core;

namespace PatchBolt.Application;

public interface IDeviceReadRepository
{
    Task<IReadOnlyList<Device>> GetDevicesAsync(DeviceFilter? filter, CancellationToken cancellationToken);
}

public sealed record DeviceFilter(string? Search = null, string? OperatingSystem = null, string? Subnet = null, string? Status = null, string? IdentityStatus = null, string? ScanState = null, string? ScanAge = null, string? Role = null, string? Build = null, string? Edition = null, string? LifecycleStatus = null);

public interface IDashboardService
{
    Task<DashboardSummary> GetSummaryAsync(CancellationToken cancellationToken);
    Task<IReadOnlyList<Device>> GetDevicesAsync(DeviceFilter filter, CancellationToken cancellationToken);
}

public interface IAuditWriter
{
    Task WriteAsync(string actor, string action, string outcome, CancellationToken cancellationToken, string? resource = null);
}


public sealed record EndpointScanReport(
    string Id,
    string JobId,
    string Hostname,
    string AdObjectGuid,
    string ScanMode,
    DateTimeOffset CollectedUtc,
    DateTimeOffset PersistedUtc,
    string LifecycleStatus,
    DateOnly? LifecycleSupportEndDate,
    string LifecycleMessage,
    string LifecycleSnapshotId,
    string LifecycleSnapshotSha256,
    DateTimeOffset LifecycleSnapshotRetrievedUtc,
    string LifecycleSnapshotSourceUrl,
    EndpointScanResult Result);

public interface IEndpointScanResultReadRepository
{
    Task<EndpointScanReport?> GetLatestAsync(string hostname, CancellationToken cancellationToken);
}
