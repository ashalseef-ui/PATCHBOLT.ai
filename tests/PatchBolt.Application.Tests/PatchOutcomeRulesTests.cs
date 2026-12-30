using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class PatchOutcomeRulesTests
{
    [Theory]
    [InlineData(PatchInstallOutcome.Installed, PatchVerificationState.Verified, "Installed and verified")]
    [InlineData(PatchInstallOutcome.Installed, PatchVerificationState.Missing, "STILL MISSING although the installer reported success")]
    [InlineData(PatchInstallOutcome.InstallFailed, PatchVerificationState.Missing, "FAILED, still missing: timeout")]
    [InlineData(PatchInstallOutcome.InstallFailed, PatchVerificationState.Unknown, "FAILED, not yet verified: timeout")]
    [InlineData(PatchInstallOutcome.Skipped, PatchVerificationState.Missing, "NOT INSTALLED, still missing: not applicable")]
    [InlineData(PatchInstallOutcome.Planned, PatchVerificationState.Unknown, "NOT CONFIRMED: no response")]
    public void Outcome_description_preserves_install_and_verification_distinction(
        PatchInstallOutcome install, PatchVerificationState verification, string expected)
    {
        var detail = install switch
        {
            PatchInstallOutcome.InstallFailed => "timeout",
            PatchInstallOutcome.Skipped => "not applicable",
            PatchInstallOutcome.Planned => "no response",
            _ => ""
        };
        Assert.Equal(expected, PatchOutcomeRules.Describe(install, verification, detail));
    }

    [Fact]
    public void Failure_has_precedence_over_incomplete_and_done()
    {
        Assert.Equal(ManualJobState.Failed, PatchOutcomeRules.AggregateJobState(
            [PatchInstallOutcome.Skipped, PatchInstallOutcome.InstallFailed, PatchInstallOutcome.Installed]));
    }

    [Fact]
    public void Skipped_or_unconfirmed_updates_produce_incomplete_not_failed()
    {
        Assert.Equal(ManualJobState.Incomplete, PatchOutcomeRules.AggregateJobState(
            [PatchInstallOutcome.Installed, PatchInstallOutcome.Skipped]));
        Assert.Equal(ManualJobState.Incomplete, PatchOutcomeRules.AggregateJobState(
            [PatchInstallOutcome.StillMissing]));
        Assert.False(PatchOutcomeRules.CountsTowardFailureBrake(PatchInstallOutcome.Skipped));
        Assert.False(PatchOutcomeRules.CountsTowardFailureBrake(PatchInstallOutcome.Unconfirmed));
        Assert.True(PatchOutcomeRules.CountsTowardFailureBrake(PatchInstallOutcome.InstallFailed));
    }

    [Fact]
    public void Only_fully_installed_and_verified_outcomes_are_done()
    {
        Assert.Equal(ManualJobState.Done, PatchOutcomeRules.AggregateJobState(
            [PatchInstallOutcome.Installed, PatchInstallOutcome.Verified]));
    }

    [Fact]
    public void Empty_outcome_set_is_done()
    {
        Assert.Equal(ManualJobState.Done, PatchOutcomeRules.AggregateJobState([]));
    }

    [Fact]
    public void Failure_brake_trips_once_at_threshold_and_is_thread_safe()
    {
        var brake = new FailureBrake(25);
        var announcements = 0;
        Parallel.For(0, 100, _ =>
        {
            if (brake.RecordFailure())
                Interlocked.Increment(ref announcements);
        });

        Assert.Equal(100, brake.FailureCount);
        Assert.True(brake.IsTripped);
        Assert.Equal(1, announcements);
    }

    [Fact]
    public void Failure_brake_rejects_non_positive_limit()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new FailureBrake(0));
    }
}
