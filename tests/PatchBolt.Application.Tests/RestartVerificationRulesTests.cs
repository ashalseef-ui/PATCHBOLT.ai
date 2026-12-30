using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class RestartVerificationRulesTests
{
    [Theory]
    [InlineData(true, EndpointOperatingRole.Workstation, false, true)]
    [InlineData(false, EndpointOperatingRole.Workstation, false, false)]
    [InlineData(true, EndpointOperatingRole.MemberServer, false, false)]
    [InlineData(true, EndpointOperatingRole.DomainController, false, false)]
    [InlineData(true, EndpointOperatingRole.Unknown, false, false)]
    [InlineData(true, EndpointOperatingRole.Workstation, true, false)]
    public void Restart_requires_explicit_selection_workstation_role_and_no_stop_request(
        bool selected, EndpointOperatingRole role, bool stopRequested, bool expected) =>
        Assert.Equal(expected, RestartVerificationRules.IsRestartPermitted(selected, role, stopRequested));

    [Fact]
    public void Offline_confirmation_requires_three_consecutive_checks()
    {
        Assert.Equal(1, RestartVerificationRules.RecordConnectivityCheck(0, false));
        Assert.Equal(2, RestartVerificationRules.RecordConnectivityCheck(1, false));
        Assert.Equal(3, RestartVerificationRules.RecordConnectivityCheck(2, false));
        Assert.Equal(0, RestartVerificationRules.RecordConnectivityCheck(2, true));
        Assert.False(RestartVerificationRules.HasConfirmedOffline(2));
        Assert.True(RestartVerificationRules.HasConfirmedOffline(3));
    }

    [Fact]
    public void Online_return_waits_for_offline_confirmation_and_startup_grace_period()
    {
        var started = DateTimeOffset.Parse("2026-12-30T10:00:00Z");
        Assert.False(RestartVerificationRules.CanAcceptOnlineReturn(false, started, started.AddMinutes(5), TimeSpan.FromMinutes(2)));
        Assert.False(RestartVerificationRules.CanAcceptOnlineReturn(true, started, started.AddMinutes(1), TimeSpan.FromMinutes(2)));
        Assert.True(RestartVerificationRules.CanAcceptOnlineReturn(true, started, started.AddMinutes(2), TimeSpan.FromMinutes(2)));
    }

    [Fact]
    public void Boot_time_must_be_newer_than_pre_restart_value()
    {
        var before = DateTimeOffset.Parse("2026-12-30T09:00:00Z");
        Assert.False(RestartVerificationRules.HasBootTimeChanged(before, before));
        Assert.False(RestartVerificationRules.HasBootTimeChanged(before, before.AddMinutes(-1)));
        Assert.False(RestartVerificationRules.HasBootTimeChanged(null, before.AddMinutes(1)));
        Assert.True(RestartVerificationRules.HasBootTimeChanged(before, before.AddMinutes(1)));
    }

    [Theory]
    [InlineData(0, false, false, RestartVerificationPhase.AwaitingOfflineConfirmation)]
    [InlineData(3, false, false, RestartVerificationPhase.AwaitingOnlineReturn)]
    [InlineData(3, true, false, RestartVerificationPhase.AwaitingBootTimeChange)]
    [InlineData(3, true, true, RestartVerificationPhase.Verified)]
    public void Verification_phase_follows_the_complete_restart_handshake(
        int offlineChecks, bool onlineReturn, bool bootChanged, RestartVerificationPhase expected) =>
        Assert.Equal(expected, RestartVerificationRules.EvaluatePhase(offlineChecks, onlineReturn, bootChanged));
}
