namespace PatchBolt.Application;

public sealed record LifecycleCatalogEntry(
    string ProductName, string Edition, string Release, string SupportPolicy,
    DateOnly? MainstreamEndDate, DateOnly? ExtendedEndDate,
    DateOnly? RetirementDate, DateOnly? ReleaseEndDate);

public interface ILifecycleCatalogReader
{
    Task<IReadOnlyList<LifecycleCatalogEntry>?> GetActiveRecordsAsync(CancellationToken cancellationToken);
}

public static class LifecycleCatalogAssessmentRules
{
    public static OsLifecycleAssessment? Assess(string? operatingSystem, string? build,
        IReadOnlyList<LifecycleCatalogEntry> records, DateOnly asOf)
    {
        ArgumentNullException.ThrowIfNull(records);
        if (string.IsNullOrWhiteSpace(operatingSystem)) return null;
        var os = operatingSystem.Trim();
        if ((!Has(os, "Windows 10") && !Has(os, "Windows 11")) ||
            Has(os, "LTSC") || Has(os, "LTSB") || Has(os, "multi-session")) return null;

        var product = Has(os, "Windows 11") ? "Windows 11" : "Windows 10";
        var edition = ResolveEdition(os);
        var release = ResolveRelease(product, build);
        if (edition is null || release is null)
            return Review(os, "edition or build-to-release mapping is not recognized");

        var matches = records.Where(row =>
            string.Equals(row.ProductName.Trim(), product, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(row.Edition.Trim(), edition, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(row.Release.Trim(), release, StringComparison.OrdinalIgnoreCase)).ToArray();
        if (matches.Length != 1)
            return Review(os, matches.Length == 0
                ? $"no exact Microsoft catalogue row matched {product}, {edition}, {release}"
                : $"multiple Microsoft catalogue rows matched {product}, {edition}, {release}");

        var row = matches[0];
        var endDate = row.SupportPolicy.Trim().ToLowerInvariant() switch
        {
            "fixed" => row.ExtendedEndDate ?? row.MainstreamEndDate,
            "modern" => row.ReleaseEndDate ?? row.RetirementDate,
            "component" => row.RetirementDate ?? row.ReleaseEndDate ?? row.ExtendedEndDate ?? row.MainstreamEndDate,
            _ => null
        };
        if (!endDate.HasValue)
            return new OsLifecycleAssessment(OsLifecycleStatus.Unknown, null,
                $"The exact Microsoft catalogue row for {product} {edition} {release} has no usable support end date.");

        if (product == "Windows 10" && release == "22H2" && asOf >= endDate.Value)
            return new OsLifecycleAssessment(OsLifecycleStatus.ExtendedSecurityUpdatesUnverified, endDate,
                $"Windows 10 22H2 base support ended {endDate:yyyy-MM-dd}. ESU enrollment and entitlement are not verified.");

        return asOf >= endDate.Value
            ? new OsLifecycleAssessment(OsLifecycleStatus.EndOfSupport, endDate,
                $"Microsoft lifecycle catalogue reports {product} {edition} {release} ended on {endDate:yyyy-MM-dd}.")
            : new OsLifecycleAssessment(OsLifecycleStatus.Supported, endDate,
                $"Microsoft lifecycle catalogue reports {product} {edition} {release} supported through {endDate:yyyy-MM-dd}.");
    }

    private static string? ResolveEdition(string os)
    {
        if (Has(os, "Enterprise") && Has(os, "Education")) return null;
        if (Has(os, "Enterprise")) return "Enterprise";
        if (Has(os, "Education")) return "Education";
        if (Has(os, "Pro")) return "Pro";
        if (Has(os, "Home")) return "Home";
        return null;
    }

    private static string? ResolveRelease(string product, string? build)
    {
        if (!int.TryParse(build, System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture, out var number)) return null;
        if (product == "Windows 10") return number == 19045 ? "22H2" : null;
        return number switch
        {
            22000 => "21H2", 22621 => "22H2", 22631 => "23H2",
            26100 => "24H2", 26200 => "25H2", 26300 => "26H2",
            _ => null
        };
    }

    private static OsLifecycleAssessment Review(string os, string reason) =>
        new(OsLifecycleStatus.SpecialLifecycleReview, null,
            $"{os}: Microsoft lifecycle catalogue match requires review because {reason}.");

    private static bool Has(string value, string token) =>
        value.Contains(token, StringComparison.OrdinalIgnoreCase);
}
