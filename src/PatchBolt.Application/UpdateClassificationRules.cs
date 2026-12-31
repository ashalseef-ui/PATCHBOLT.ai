using System.Text.RegularExpressions;

namespace PatchBolt.Application;

public enum PatchUpdateCategory
{
    Driver,
    ServicingStack,
    DotNet,
    DefenderMsrt,
    FeatureUpgrade,
    SecurityCumulative,
    Other
}

public static partial class UpdateClassificationRules
{
    private static bool Has(string? value, string token) =>
        !string.IsNullOrEmpty(value) && value.Contains(token, StringComparison.OrdinalIgnoreCase);

    public static PatchUpdateCategory Classify(string? title, string? updateType = "")
    {
        if (Has(updateType, "Driver")) return PatchUpdateCategory.Driver;
        if (Has(title, "Servicing Stack")) return PatchUpdateCategory.ServicingStack;
        if (Has(title, ".NET")) return PatchUpdateCategory.DotNet;
        if (Has(title, "Defender") || Has(title, "Security Intelligence") ||
            Has(title, "Malicious Software Removal"))
            return PatchUpdateCategory.DefenderMsrt;

        // Quality updates can contain Windows version text; check them before feature upgrades.
        if (Has(title, "Cumulative Update") || Has(title, "Monthly Quality Rollup") ||
            Has(title, "Security Update") || BuildNumberUpdateRegex().IsMatch(title ?? ""))
            return PatchUpdateCategory.SecurityCumulative;

        if (Has(title, "Feature update") || Has(title, "Windows 11, version") ||
            Has(title, "Windows 10, version"))
            return PatchUpdateCategory.FeatureUpgrade;

        return PatchUpdateCategory.Other;
    }

    public static bool IsExcludedFromStandaloneDeployment(string? title, string? knowledgeBase) =>
        Has(title, "KB5001716") || Has(knowledgeBase, "KB5001716");

    // Defender definitions reuse a KB number; compare their titles instead.
    public static bool IsReportedMissingByScan(
        string? installedTitle,
        string? installedKnowledgeBase,
        IEnumerable<(string? Title, string? KnowledgeBase)> scanMissingUpdates)
    {
        ArgumentNullException.ThrowIfNull(scanMissingUpdates);

        var installedKb = installedKnowledgeBase?.Trim();
        return scanMissingUpdates.Any(update =>
            (!string.IsNullOrWhiteSpace(installedTitle) &&
             string.Equals(installedTitle.Trim(), update.Title?.Trim(), StringComparison.OrdinalIgnoreCase)) ||
            (!string.IsNullOrWhiteSpace(installedKb) &&
             !string.Equals(installedKb, "KB2267602", StringComparison.OrdinalIgnoreCase) &&
             string.Equals(installedKb, update.KnowledgeBase?.Trim(), StringComparison.OrdinalIgnoreCase)));
    }

    [GeneratedRegex(@"\(KB\d+\)\s*\(\d{5}\.\d+\)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex BuildNumberUpdateRegex();
}

public static partial class UpdateInstallOrder
{
    public static int Rank(string? title) => UpdateClassificationRules.Classify(title) switch
    {
        PatchUpdateCategory.ServicingStack => 0,
        PatchUpdateCategory.SecurityCumulative => 1,
        PatchUpdateCategory.DotNet => 2,
        PatchUpdateCategory.DefenderMsrt => 4,
        _ => 3
    };

    public static bool IsRequired(string? title) => Rank(title) <= 1;

    public static long KnowledgeBaseNumber(string? title)
    {
        var match = KnowledgeBaseRegex().Match(title ?? "");
        return match.Success && long.TryParse(match.Groups[1].Value,
            System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var number)
            ? number : long.MaxValue;
    }

    public static IEnumerable<T> Sort<T>(IEnumerable<T> updates, Func<T, string?> title) =>
        updates.OrderBy(item => Rank(title(item))).ThenBy(item => KnowledgeBaseNumber(title(item)));

    [GeneratedRegex(@"KB(\d+)", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KnowledgeBaseRegex();
}
