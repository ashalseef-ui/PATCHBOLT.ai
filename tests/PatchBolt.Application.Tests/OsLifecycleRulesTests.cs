using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class OsLifecycleRulesTests
{
    private static readonly DateOnly CurrentDate = new(2026, 12, 30);

    [Theory]
    [InlineData("Windows 11 Pro", "22000", OsLifecycleStatus.EndOfSupport)]
    [InlineData("Windows 11 Pro", "22631", OsLifecycleStatus.EndOfSupport)]
    [InlineData("Windows 11 Enterprise", "22631", OsLifecycleStatus.EndOfSupport)]
    [InlineData("Windows 11 Pro", "26100", OsLifecycleStatus.EndOfSupport)]
    [InlineData("Windows 11 Enterprise", "26100", OsLifecycleStatus.Supported)]
    [InlineData("Windows 11 Pro", "26200", OsLifecycleStatus.Supported)]
    [InlineData("Windows 11 Enterprise", "26300", OsLifecycleStatus.Supported)]
    [InlineData("Windows 11 Pro", "28000", OsLifecycleStatus.Supported)]
    public void Windows_11_lifecycle_depends_on_release_build_and_edition(
        string os, string build, OsLifecycleStatus expected) =>
        Assert.Equal(expected, OsLifecycleRules.Assess(os, build, CurrentDate).Status);

    [Theory]
    [InlineData("Windows Server 2012 R2", OsLifecycleStatus.EndOfSupport)]
    [InlineData("Windows Server 2016", OsLifecycleStatus.Supported)]
    [InlineData("Windows Server 2019", OsLifecycleStatus.Supported)]
    [InlineData("Windows Server 2022", OsLifecycleStatus.Supported)]
    [InlineData("Windows Server 2025", OsLifecycleStatus.Supported)]
    public void Windows_server_lifecycle_uses_published_support_dates(
        string os, OsLifecycleStatus expected) =>
        Assert.Equal(expected, OsLifecycleRules.Assess(os, "", CurrentDate).Status);

    [Fact]
    public void Windows_11_21h2_uses_edition_specific_end_dates()
    {
        var pro = OsLifecycleRules.Assess("Windows 11 Pro", "22000", CurrentDate);
        var enterprise = OsLifecycleRules.Assess("Windows 11 Enterprise", "22000", CurrentDate);

        Assert.Equal(new DateOnly(2023, 10, 10), pro.SupportEndDate);
        Assert.Equal(new DateOnly(2024, 10, 8), enterprise.SupportEndDate);
        Assert.Equal(OsLifecycleStatus.EndOfSupport, pro.Status);
        Assert.Equal(OsLifecycleStatus.EndOfSupport, enterprise.Status);
    }

    [Fact]
    public void Windows_server_2012_transitions_from_extended_support_to_unverified_esu_then_end_of_support()
    {
        var beforeEsu = OsLifecycleRules.Assess("Windows Server 2012 R2", "", new DateOnly(2023, 10, 9));
        var duringEsu = OsLifecycleRules.Assess("Windows Server 2012 R2", "", new DateOnly(2023, 10, 10));
        var afterEsu = OsLifecycleRules.Assess("Windows Server 2012 R2", "", new DateOnly(2026, 10, 13));

        Assert.Equal(OsLifecycleStatus.Supported, beforeEsu.Status);
        Assert.Equal(OsLifecycleStatus.ExtendedSecurityUpdatesUnverified, duringEsu.Status);
        Assert.Equal(new DateOnly(2026, 10, 13), duringEsu.SupportEndDate);
        Assert.Contains("enrollment and entitlement are not verified", duringEsu.Message);
        Assert.Equal(OsLifecycleStatus.EndOfSupport, afterEsu.Status);
    }

    [Fact]
    public void Windows_server_2016_transitions_from_extended_support_to_unverified_esu_then_end_of_support()
    {
        var beforeEsu = OsLifecycleRules.Assess("Windows Server 2016", "", new DateOnly(2027, 1, 11));
        var duringEsu = OsLifecycleRules.Assess("Windows Server 2016", "", new DateOnly(2027, 1, 12));
        var afterEsu = OsLifecycleRules.Assess("Windows Server 2016", "", new DateOnly(2030, 1, 8));

        Assert.Equal(OsLifecycleStatus.Supported, beforeEsu.Status);
        Assert.Equal(OsLifecycleStatus.ExtendedSecurityUpdatesUnverified, duringEsu.Status);
        Assert.Equal(new DateOnly(2030, 1, 8), duringEsu.SupportEndDate);
        Assert.Contains("enrollment and entitlement are not verified", duringEsu.Message);
        Assert.Equal(OsLifecycleStatus.EndOfSupport, afterEsu.Status);
    }

    [Theory]
    [InlineData("Windows 10 Enterprise LTSC 2021", "19044", "2027-01-12", OsLifecycleStatus.Supported)]
    [InlineData("Windows 10 IoT Enterprise LTSC 2021", "19044", "2032-01-13", OsLifecycleStatus.Supported)]
    [InlineData("Windows 10 Enterprise LTSC 2019", "17763", "2029-01-09", OsLifecycleStatus.Supported)]
    public void Windows_10_ltsc_releases_use_exact_product_build_and_end_date(
        string os, string build, string endDate, OsLifecycleStatus expected)
    {
        var result = OsLifecycleRules.Assess(os, build, CurrentDate);
        Assert.Equal(expected, result.Status);
        Assert.Equal(DateOnly.Parse(endDate), result.SupportEndDate);
    }

    [Fact]
    public void Windows_10_2016_ltsb_reports_esu_as_unverified()
    {
        var result = OsLifecycleRules.Assess(
            "Windows 10 Enterprise 2016 LTSB", "14393", CurrentDate);

        Assert.Equal(OsLifecycleStatus.ExtendedSecurityUpdatesUnverified, result.Status);
        Assert.Equal(new DateOnly(2029, 10, 9), result.SupportEndDate);
        Assert.Contains("enrollment and entitlement are not verified", result.Message);
    }

    [Theory]
    [InlineData("Windows 10 Enterprise LTSC 2021", "17763")]
    [InlineData("Windows 10 IoT Enterprise LTSC 2021", "19045")]
    [InlineData("Windows 10 Enterprise LTSC 2019", "19044")]
    [InlineData("Windows 10 Enterprise LTSC 2016", "14393")]
    public void Windows_10_ltsc_product_build_mismatch_requires_special_review(string os, string build)
    {
        Assert.Equal(OsLifecycleStatus.SpecialLifecycleReview,
            OsLifecycleRules.Assess(os, build, CurrentDate).Status);
    }

    [Fact]
    public void Windows_10_base_support_end_does_not_assume_esu_enrollment()
    {
        var result = OsLifecycleRules.Assess("Windows 10 Enterprise", "19045", CurrentDate);
        Assert.Equal(OsLifecycleStatus.ExtendedSecurityUpdatesUnverified, result.Status);
        Assert.Contains("ESU enrollment", result.Message);
    }

    [Fact]
    public void Windows_10_pre_22h2_build_is_out_of_support()
    {
        Assert.Equal(OsLifecycleStatus.EndOfSupport,
            OsLifecycleRules.Assess("Windows 10 Pro", "19044", CurrentDate).Status);
    }

    [Fact]
    public void Special_ltsc_and_unknown_builds_fail_to_explicit_review_not_false_supported()
    {
        var supportedLtsc = OsLifecycleRules.Assess(
            "Windows 10 Enterprise LTSC 2021", "19044", CurrentDate);
        Assert.Equal(OsLifecycleStatus.Supported, supportedLtsc.Status);
        Assert.Equal(new DateOnly(2027, 1, 12), supportedLtsc.SupportEndDate);
        Assert.Equal(OsLifecycleStatus.Unknown,
            OsLifecycleRules.Assess("Windows 11 Enterprise", "unknown", CurrentDate).Status);
        Assert.Equal(OsLifecycleStatus.Unknown,
            OsLifecycleRules.Assess("Ubuntu", "1", CurrentDate).Status);
    }

    [Fact]
    public void Lifecycle_assessment_changes_at_the_published_end_date()
    {
        var before = OsLifecycleRules.Assess("Windows 11 Pro", "26100", new DateOnly(2026, 10, 12));
        var after = OsLifecycleRules.Assess("Windows 11 Pro", "26100", new DateOnly(2026, 10, 13));
        Assert.Equal(OsLifecycleStatus.Supported, before.Status);
        Assert.Equal(OsLifecycleStatus.EndOfSupport, after.Status);
    }
}
