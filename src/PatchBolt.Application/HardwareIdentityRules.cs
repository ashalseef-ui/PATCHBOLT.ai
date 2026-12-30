namespace PatchBolt.Application;

public static class HardwareIdentityRules
{
    private static readonly Guid KnownDummyOemUuid =
        Guid.Parse("03000200-0400-0500-0006-000700080009");

    public static string? NormalizeHardwareUuid(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || !Guid.TryParse(value.Trim(), out var parsed))
            return null;

        var compact = value.Trim().Replace("-", "", StringComparison.Ordinal).Replace("{", "", StringComparison.Ordinal)
            .Replace("}", "", StringComparison.Ordinal);
        if (parsed == Guid.Empty ||
            compact.All(character => character == 'F' || character == 'f') ||
            parsed == KnownDummyOemUuid)
            return null;

        return parsed.ToString("D");
    }

    // MachineGuid is a registry-based fallback, not a hardware UUID. Keep it separately
    // labelled so it can never be mistaken for stronger hardware identity evidence.
    public static string? NormalizeMachineGuid(string? value) =>
        Guid.TryParse(value?.Trim(), out var parsed) && parsed != Guid.Empty
            ? parsed.ToString("D")
            : null;
}
