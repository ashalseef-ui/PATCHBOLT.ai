using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class LifecycleCatalogAssessmentRulesTests
{
    [Fact]
    public void Exact_windows_11_product_edition_and_release_match_uses_catalogue_date()
    {
        var records = new[]
        {
            Entry("Windows 11", "Enterprise", "24H2", new DateOnly(2027, 10, 12)),
            Entry("Windows 11", "Pro", "24H2", new DateOnly(2026, 10, 13))
        };
        var result = LifecycleCatalogAssessmentRules.Assess(
            "Windows 11 Enterprise", "26100", records, new DateOnly(2027, 1, 1));
        Assert.Equal(OsLifecycleStatus.Supported, result?.Status);
        Assert.Equal(new DateOnly(2027, 10, 12), result?.SupportEndDate);
    }

    [Fact]
    public void Missing_or_ambiguous_catalogue_match_requires_special_review()
    {
        var missing = LifecycleCatalogAssessmentRules.Assess(
            "Windows 11 Enterprise", "26100", [], new DateOnly(2027, 1, 1));
        var ambiguous = LifecycleCatalogAssessmentRules.Assess(
            "Windows 11 Enterprise", "26100",
            [Entry("Windows 11", "Enterprise", "24H2", new DateOnly(2027, 10, 12)),
             Entry("Windows 11", "Enterprise", "24H2", new DateOnly(2027, 10, 12))],
            new DateOnly(2027, 1, 1));
        Assert.Equal(OsLifecycleStatus.SpecialLifecycleReview, missing?.Status);
        Assert.Equal(OsLifecycleStatus.SpecialLifecycleReview, ambiguous?.Status);
    }

    [Fact]
    public void Windows_10_base_support_end_does_not_claim_esu_entitlement()
    {
        var result = LifecycleCatalogAssessmentRules.Assess(
            "Windows 10 Enterprise", "19045",
            [Entry("Windows 10", "Enterprise", "22H2", new DateOnly(2025, 10, 14))],
            new DateOnly(2027, 1, 1));
        Assert.Equal(OsLifecycleStatus.ExtendedSecurityUpdatesUnverified, result?.Status);
        Assert.Equal(new DateOnly(2025, 10, 14), result?.SupportEndDate);
    }

    [Fact]
    public void Special_lifecycle_and_server_products_remain_with_existing_rules()
    {
        var records = new[] { Entry("Windows 11", "Enterprise", "24H2", new DateOnly(2027, 10, 12)) };
        Assert.Null(LifecycleCatalogAssessmentRules.Assess(
            "Windows 10 Enterprise LTSC 2021", "19044", records, new DateOnly(2027, 1, 1)));
        Assert.Null(LifecycleCatalogAssessmentRules.Assess(
            "Windows Server 2025", "", records, new DateOnly(2027, 1, 1)));
    }

    private static LifecycleCatalogEntry Entry(string product, string edition, string release, DateOnly endDate) =>
        new(product, edition, release, "Fixed", null, endDate, null, null);
}
