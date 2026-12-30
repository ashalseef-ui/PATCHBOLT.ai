using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class ManualScanRequestRulesTests
{
    [Theory]
    [InlineData("OnlineScan", true)]
    [InlineData("OfflineScan", true)]
    [InlineData("Deployment", false)]
    [InlineData("Restart", false)]
    [InlineData("onlineScan", false)]
    [InlineData("", false)]
    public void Only_explicit_manual_scan_types_are_supported(string type, bool expected) =>
        Assert.Equal(expected, ManualScanRequestRules.IsSupportedScanType(type));

    [Fact]
    public void Valid_unique_targets_are_accepted()
    {
        var targets = new[]
        {
            new ManualScanTargetIdentity("PC-01", Guid.NewGuid().ToString("D")),
            new ManualScanTargetIdentity("PC-02", Guid.NewGuid().ToString("D"))
        };

        Assert.True(ManualScanRequestRules.IsValidSelection(targets, out var error));
        Assert.Equal("", error);
    }

    [Fact]
    public void Duplicate_hostname_is_rejected_case_insensitively()
    {
        var guid = Guid.NewGuid().ToString("D");
        var targets = new[]
        {
            new ManualScanTargetIdentity("PC-01", guid),
            new ManualScanTargetIdentity("pc-01", Guid.NewGuid().ToString("D"))
        };

        Assert.False(ManualScanRequestRules.IsValidSelection(targets, out _));
    }

    [Fact]
    public void Invalid_hostname_or_guid_is_rejected()
    {
        Assert.False(ManualScanRequestRules.IsValidSelection(
            [new ManualScanTargetIdentity("bad/name", Guid.NewGuid().ToString("D"))], out _));
        Assert.False(ManualScanRequestRules.IsValidSelection(
            [new ManualScanTargetIdentity("PC-01", "not-a-guid")], out _));
    }

    [Fact]
    public void Empty_or_oversized_selection_is_rejected()
    {
        Assert.False(ManualScanRequestRules.IsValidSelection([], out _));
        var tooMany = Enumerable.Range(0, 5001)
            .Select(index => new ManualScanTargetIdentity($"PC-{index:D4}", Guid.NewGuid().ToString("D")))
            .ToArray();
        Assert.False(ManualScanRequestRules.IsValidSelection(tooMany, out _));
    }
}
