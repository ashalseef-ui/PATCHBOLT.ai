namespace PatchBolt.Application;

public static class ActiveDirectoryComputerRules
{
    public static bool IsValidComputerName(string name) =>
        !string.IsNullOrWhiteSpace(name) &&
        name.Length <= 63 &&
        name[0] is not '.' and not '-' &&
        name[^1] is not '.' and not '-' &&
        !name.Contains("..", StringComparison.Ordinal) &&
        name.All(character =>
            character is >= 'A' and <= 'Z' or >= 'a' and <= 'z' or
                >= '0' and <= '9' or '.' or '_' or '-');

    public static DateTimeOffset? ParseLastLogonFileTime(string? value)
    {
        if (!long.TryParse(value, System.Globalization.NumberStyles.Integer,
                System.Globalization.CultureInfo.InvariantCulture, out var fileTime) || fileTime <= 0)
            return null;
        try
        {
            return DateTimeOffset.FromFileTime(fileTime);
        }
        catch (ArgumentOutOfRangeException)
        {
            return null;
        }
    }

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
