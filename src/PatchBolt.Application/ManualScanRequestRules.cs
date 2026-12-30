namespace PatchBolt.Application;

public sealed record ManualScanTargetIdentity(string Hostname, string AdObjectGuid);

public static class ManualScanRequestRules
{
    public static bool IsValidSelection(
        IReadOnlyList<ManualScanTargetIdentity>? targets,
        out string error)
    {
        if (targets is null || targets.Count is < 1 or > 5000)
        {
            error = "Select between 1 and 5,000 inventoried endpoints.";
            return false;
        }

        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var target in targets)
        {
            if (!ActiveDirectoryComputerRules.IsValidComputerName(target.Hostname) ||
                !Guid.TryParse(target.AdObjectGuid, out _) || !names.Add(target.Hostname))
            {
                error = "Targets must contain unique valid hostnames and AD object GUIDs.";
                return false;
            }
        }

        error = "";
        return true;
    }

    public static bool MatchesCurrentInventory(
        IReadOnlyList<PatchBolt.Core.Device> inventory,
        IReadOnlyList<ManualScanTargetIdentity> targets,
        out string? mismatchedHostname)
    {
        ArgumentNullException.ThrowIfNull(inventory);
        ArgumentNullException.ThrowIfNull(targets);
        var current = inventory.ToDictionary(device => device.Hostname, StringComparer.OrdinalIgnoreCase);
        foreach (var target in targets)
        {
            if (!current.TryGetValue(target.Hostname, out var device) ||
                !Guid.TryParse(device.ObjectGuid, out var currentGuid) ||
                !Guid.TryParse(target.AdObjectGuid, out var expectedGuid) ||
                currentGuid != expectedGuid ||
                !string.Equals(device.IdentityStatus, "AD identity matched", StringComparison.Ordinal))
            {
                mismatchedHostname = target.Hostname;
                return false;
            }
        }
        mismatchedHostname = null;
        return true;
    }

    public static bool IsSupportedScanType(string? type) =>
        type is "OnlineScan" or "OfflineScan";
}
