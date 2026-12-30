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
    [Fact]
    public void Current_inventory_identity_must_match_guid_and_be_ad_matched()
    {
        var guid = Guid.NewGuid().ToString("D");
        var inventory = new[]
        {
            new PatchBolt.Core.Device("PC-01", "Windows 11", "", "", "Discovered", null,
                guid, "CN=PC-01", DateTimeOffset.UtcNow, "AD identity matched")
        };
        var targets = new[] { new ManualScanTargetIdentity("PC-01", guid) };

        Assert.True(ManualScanRequestRules.MatchesCurrentInventory(inventory, targets, out var mismatch));
        Assert.Null(mismatch);
    }

    [Fact]
    public void Stale_or_unverified_inventory_identity_is_rejected()
    {
        var currentGuid = Guid.NewGuid().ToString("D");
        var oldGuid = Guid.NewGuid().ToString("D");
        var inventory = new[]
        {
            new PatchBolt.Core.Device("PC-01", "Windows 11", "", "", "Discovered", null,
                currentGuid, "CN=PC-01", DateTimeOffset.UtcNow, "AD identity matched"),
            new PatchBolt.Core.Device("PC-02", "Windows 11", "", "", "Discovered", null,
                currentGuid, "CN=PC-02", DateTimeOffset.UtcNow, "Unverified")
        };

        Assert.False(ManualScanRequestRules.MatchesCurrentInventory(inventory,
            [new ManualScanTargetIdentity("PC-01", oldGuid)], out var oldMismatch));
        Assert.Equal("PC-01", oldMismatch);
        Assert.False(ManualScanRequestRules.MatchesCurrentInventory(inventory,
            [new ManualScanTargetIdentity("PC-02", currentGuid)], out var unverifiedMismatch));
        Assert.Equal("PC-02", unverifiedMismatch);
        Assert.False(ManualScanRequestRules.MatchesCurrentInventory(inventory,
            [new ManualScanTargetIdentity("PC-MISSING", Guid.NewGuid().ToString("D"))], out var missing));
        Assert.Equal("PC-MISSING", missing);
    }

}
