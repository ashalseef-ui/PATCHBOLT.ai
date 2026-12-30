using PatchBolt.Core;

namespace PatchBolt.Application;

/// <summary>Ensures a probe target is still the exact AD identity imported into the central inventory.</summary>
public static class CurrentInventoryIdentityGuard
{
    public static async Task<bool> MatchesAsync(
        IDeviceReadRepository repository, string hostname, string adObjectGuid,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(repository);
        if (!Guid.TryParse(adObjectGuid, out var expectedGuid)) return false;

        var candidates = await repository.GetDevicesAsync(new DeviceFilter(Search: hostname), cancellationToken);
        var exact = candidates.Where(device =>
            string.Equals(device.Hostname, hostname, StringComparison.OrdinalIgnoreCase)).ToArray();

        return exact.Length == 1 &&
            string.Equals(exact[0].IdentityStatus, "AD identity matched", StringComparison.Ordinal) &&
            Guid.TryParse(exact[0].ObjectGuid, out var inventoryGuid) &&
            inventoryGuid == expectedGuid;
    }
}
