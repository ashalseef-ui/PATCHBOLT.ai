using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class UpdateClassificationRulesTests
{
    [Theory]
    [InlineData("Intel - Display - 31.0", "Driver", PatchUpdateCategory.Driver)]
    [InlineData("2026-12 Servicing Stack Update", "", PatchUpdateCategory.ServicingStack)]
    [InlineData("2026-12 Cumulative Update for Windows 11, version 24H2", "", PatchUpdateCategory.SecurityCumulative)]
    [InlineData(".NET 8.0.12 Update", "", PatchUpdateCategory.DotNet)]
    [InlineData("Microsoft Defender Antivirus Security Intelligence Update", "", PatchUpdateCategory.DefenderMsrt)]
    [InlineData("Windows 11, version 25H2 Feature Update", "", PatchUpdateCategory.FeatureUpgrade)]
    [InlineData("Windows 11, version 24H2 (KB123456) (26100.1234)", "", PatchUpdateCategory.SecurityCumulative)]
    [InlineData("Unknown vendor utility update", "", PatchUpdateCategory.Other)]
    public void Classification_matches_desktop_category_precedence(
        string title, string updateType, PatchUpdateCategory expected) =>
        Assert.Equal(expected, UpdateClassificationRules.Classify(title, updateType));

    [Theory]
    [InlineData("2026-12 Servicing Stack Update (KB5070001)", 0, true)]
    [InlineData("2026-12 Cumulative Update (KB5070002)", 1, true)]
    [InlineData(".NET 8 Update (KB5070003)", 2, false)]
    [InlineData("Third-party utility update (KB5070004)", 3, false)]
    [InlineData("Microsoft Defender Intelligence Update (KB5070005)", 4, false)]
    public void Install_order_and_required_gate_match_desktop_contract(
        string title, int rank, bool required)
    {
        Assert.Equal(rank, UpdateInstallOrder.Rank(title));
        Assert.Equal(required, UpdateInstallOrder.IsRequired(title));
    }

    [Fact]
    public void Sort_uses_category_rank_then_numeric_kb_order()
    {
        var updates = new[]
        {
            "Defender Update (KB5070001)",
            "Cumulative Update (KB5070009)",
            "Servicing Stack Update (KB5070002)",
            "Cumulative Update (KB5070003)",
            ".NET Update (KB5070001)"
        };

        var sorted = UpdateInstallOrder.Sort(updates, title => title).ToArray();

        Assert.Equal(new[]
        {
            "Servicing Stack Update (KB5070002)",
            "Cumulative Update (KB5070003)",
            "Cumulative Update (KB5070009)",
            ".NET Update (KB5070001)",
            "Defender Update (KB5070001)"
        }, sorted);
    }

    [Fact]
    public void Missing_kb_number_sorts_after_numbered_updates_within_category() =>
        Assert.True(UpdateInstallOrder.KnowledgeBaseNumber("Cumulative Update") >
                    UpdateInstallOrder.KnowledgeBaseNumber("Cumulative Update (KB5070001)"));
    [Theory]
    [InlineData("Update for Windows KB5001716", "")]
    [InlineData("Windows update", "KB5001716")]
    [InlineData("Windows update", "KB5001717")]
    public void Standalone_deployment_exclusion_matches_desktop_rule(
        string title, string knowledgeBase)
    {
        var excluded = UpdateClassificationRules.IsExcludedFromStandaloneDeployment(title, knowledgeBase);
        Assert.Equal(
            title.Contains("KB5001716", StringComparison.OrdinalIgnoreCase) ||
            knowledgeBase.Contains("KB5001716", StringComparison.OrdinalIgnoreCase),
            excluded);
    }

    [Fact]
    public void Scan_comparison_uses_title_for_reused_defender_definition_kb()
    {
        var missing = new[]
        {
            ("Microsoft Defender Antivirus Security Intelligence Update version 1", "KB2267602")
        };

        Assert.False(UpdateClassificationRules.IsReportedMissingByScan(
            "Microsoft Defender Antivirus Security Intelligence Update version 2",
            "KB2267602",
            missing));
        Assert.True(UpdateClassificationRules.IsReportedMissingByScan(
            "Microsoft Defender Antivirus Security Intelligence Update version 1",
            "KB2267602",
            missing));
    }

    [Fact]
    public void Scan_comparison_uses_kb_for_other_updates_even_when_title_changes()
    {
        var missing = new[] { ("2026-12 Cumulative Update", "KB5071234") };

        Assert.True(UpdateClassificationRules.IsReportedMissingByScan(
            "Cumulative Update for Windows 11", "KB5071234", missing));
        Assert.False(UpdateClassificationRules.IsReportedMissingByScan(
            "Cumulative Update for Windows 11", "KB5071235", missing));
    }
}
