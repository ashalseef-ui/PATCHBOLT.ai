using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class ActiveDirectoryComputerRulesTests
{
    [Theory]
    [InlineData("WS-01", true)]
    [InlineData("server.example.test", true)]
    [InlineData("PC_01", true)]
    [InlineData("", false)]
    [InlineData("name with spaces", false)]
    [InlineData("bad/name", false)]
    [InlineData(".hidden", false)]
    [InlineData("trailing.", false)]
    [InlineData("-leading", false)]
    [InlineData("trailing-", false)]
    [InlineData("two..dots", false)]
    public void Computer_name_validation_is_strict(string name, bool expected) =>
        Assert.Equal(expected, ActiveDirectoryComputerRules.IsValidComputerName(name));

    [Theory]
    [InlineData("Windows 11 Enterprise", 0, "513", "Workstation")]
    [InlineData("Windows Server 2022", 0, "516", "Domain controller")]
    [InlineData("Windows Server 2022", 0x2000, "515", "Domain controller")]
    [InlineData("Windows Server 2022", 0, "515", "Member server")]
    [InlineData("Windows 10", 0, "516", "Domain controller")]
    public void Computer_role_classification_protects_server_and_domain_controller_roles(
        string operatingSystem, int userAccountControl, string primaryGroupId, string expected) =>
        Assert.Equal(expected,
            ActiveDirectoryComputerRules.ClassifyRole(operatingSystem, userAccountControl, primaryGroupId));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("not-a-filetime")]
    [InlineData("0")]
    [InlineData("-1")]
    [InlineData("9223372036854775807")]
    public void Invalid_or_missing_last_logon_filetime_is_unknown(string? value) =>
        Assert.Null(ActiveDirectoryComputerRules.ParseLastLogonFileTime(value));

    [Fact]
    public void Valid_last_logon_filetime_is_parsed_as_utc()
    {
        var expected = DateTimeOffset.Parse("2026-12-30T12:00:00Z");
        var value = expected.ToFileTime().ToString(System.Globalization.CultureInfo.InvariantCulture);
        Assert.Equal(expected, ActiveDirectoryComputerRules.ParseLastLogonFileTime(value));
    }

    [Fact]
    public void Disabled_account_flag_is_detected() =>
        Assert.True(ActiveDirectoryComputerRules.IsDisabled(0x0002));

    [Fact]
    public void Enabled_account_is_not_marked_disabled() =>
        Assert.False(ActiveDirectoryComputerRules.IsDisabled(0x1000));

    [Fact]
    public void Missing_or_old_last_logon_is_stale_when_stale_filter_is_enabled()
    {
        var now = new DateTimeOffset(2026, 12, 30, 12, 0, 0, TimeSpan.Zero);
        Assert.True(ActiveDirectoryComputerRules.IsStale(null, 90, now));
        Assert.True(ActiveDirectoryComputerRules.IsStale(now.AddDays(-91), 90, now));
        Assert.False(ActiveDirectoryComputerRules.IsStale(now.AddDays(-30), 90, now));
        Assert.False(ActiveDirectoryComputerRules.IsStale(null, 0, now));
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(3651)]
    public void Stale_threshold_outside_supported_range_is_rejected(int staleDays) =>
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            ActiveDirectoryComputerRules.IsStale(null, staleDays, DateTimeOffset.UtcNow));
}
