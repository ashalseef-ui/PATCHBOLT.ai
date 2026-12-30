namespace PatchBolt.Application;

public static class ActiveDirectoryComputerRules
{
    public static bool IsValidComputerName(string name) =>
        !string.IsNullOrWhiteSpace(name) &&
        name.Length <= 63 &&
        name.All(character =>
            character is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or
                >= '0' and <= '9' or '.' or '_' or '-');

    public static bool IsDisabled(int userAccountControl) =>
        (userAccountControl & 0x0002) != 0;

    public static string ClassifyRole(string operatingSystem, int userAccountControl, string primaryGroupId)
    {
        if ((userAccountControl & 0x2000) != 0 || primaryGroupId is "516" or "521")
            return "Domain controller";
        return operatingSystem.Contains("Server", StringComparison.OrdinalIgnoreCase)
            ? "Member server"
            : "Workstation";
    }

    public static bool IsStale(DateTimeOffset? lastLogonUtc, int staleDays, DateTimeOffset nowUtc)
    {
        if (staleDays is < 0 or > 3650)
            throw new ArgumentOutOfRangeException(nameof(staleDays));
        return staleDays > 0 &&
            (lastLogonUtc is null || lastLogonUtc < nowUtc.AddDays(-staleDays));
    }
}
