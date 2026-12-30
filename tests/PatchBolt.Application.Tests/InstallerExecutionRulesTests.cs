using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class InstallerExecutionRulesTests
{
    [Theory]
    [InlineData(1618, 0, false, true)]
    [InlineData(1618, 1, false, true)]
    [InlineData(1618, 2, false, false)]
    [InlineData(1618, 0, true, false)]
    [InlineData(0, 0, false, false)]
    public void Installer_busy_retries_are_bounded_and_stop_aware(
        int exitCode, int retries, bool stopRequested, bool expected) =>
        Assert.Equal(expected, InstallerExecutionRules.CanRetryInstallerBusy(exitCode, retries, stopRequested));

    [Theory]
    [InlineData(0, true)]
    [InlineData(2359302, true)]
    [InlineData(3010, true)]
    [InlineData(1641, true)]
    [InlineData(1603, false)]
    [InlineData(1618, false)]
    public void Installer_success_codes_are_explicit(int code, bool expected) =>
        Assert.Equal(expected, InstallerExecutionRules.IsSuccessful(code));

    [Theory]
    [InlineData(3010, true)]
    [InlineData(1641, true)]
    [InlineData(0, false)]
    [InlineData(1603, false)]
    public void Restart_required_codes_are_explicit(int code, bool expected) =>
        Assert.Equal(expected, InstallerExecutionRules.RequiresRestart(code));

    [Theory]
    [InlineData(-2145124329)]
    [InlineData(-2146498530)]
    public void Known_not_applicable_codes_do_not_block_following_updates(int code)
    {
        Assert.True(InstallerExecutionRules.IsNotApplicable(code));
        Assert.False(InstallerExecutionRules.BlocksFollowingUpdates(true, code));
    }

    [Fact]
    public void Required_failure_blocks_following_updates_but_optional_failure_does_not()
    {
        Assert.True(InstallerExecutionRules.BlocksFollowingUpdates(true, 1603));
        Assert.False(InstallerExecutionRules.BlocksFollowingUpdates(false, 1603));
        Assert.False(InstallerExecutionRules.BlocksFollowingUpdates(true, 0));
    }

    [Theory]
    [InlineData(26100, true)]
    [InlineData(26099, false)]
    [InlineData(22631, false)]
    public void Checkpoint_handling_requires_build_26100_and_multiple_msu_files(
        int build, bool expected)
    {
        var files = new[] { "first.msu", "last.msu" };
        Assert.Equal(expected, InstallerExecutionRules.UsesCheckpointPackageHandling(build, files));
    }

    [Fact]
    public void Checkpoint_handling_rejects_single_or_mixed_package_sets()
    {
        Assert.False(InstallerExecutionRules.UsesCheckpointPackageHandling(26100, ["one.msu"]));
        Assert.False(InstallerExecutionRules.UsesCheckpointPackageHandling(26100, ["one.msu", "two.cab"]));
        Assert.False(InstallerExecutionRules.UsesCheckpointPackageHandling(26099, ["one.msu", "two.msu"]));
    }

    [Fact]
    public void Retry_policy_constants_preserve_desktop_two_attempts_and_sixty_second_delay()
    {
        Assert.Equal(2, InstallerExecutionRules.MaximumInstallerBusyRetries);
        Assert.Equal(60, InstallerExecutionRules.InstallerBusyRetryDelaySeconds);
    }
}
