namespace PatchBolt.Application;

public sealed record DeviceIdentityHistoryEntry(
    long Id,
    string Hostname,
    string ObjectGuid,
    string DistinguishedName,
    string OperatingSystem,
    DateTimeOffset FirstSeenUtc,
    DateTimeOffset LastSeenUtc,
    DateTimeOffset? RetiredUtc,
    string LifecycleState);

public interface IDeviceIdentityHistoryReadRepository
{
    Task<IReadOnlyList<DeviceIdentityHistoryEntry>> GetByHostnameAsync(
        string hostname, CancellationToken cancellationToken);
}
