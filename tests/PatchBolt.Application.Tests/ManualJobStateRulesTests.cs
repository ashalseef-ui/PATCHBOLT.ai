using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class ManualJobStateRulesTests
{
    [Theory]
    [InlineData(ManualJobState.Queued, ManualJobState.Running, true)]
    [InlineData(ManualJobState.Queued, ManualJobState.Cancelled, true)]
    [InlineData(ManualJobState.Queued, ManualJobState.Done, false)]
    [InlineData(ManualJobState.Running, ManualJobState.StopRequested, true)]
    [InlineData(ManualJobState.Running, ManualJobState.Done, true)]
    [InlineData(ManualJobState.Running, ManualJobState.Incomplete, true)]
    [InlineData(ManualJobState.Running, ManualJobState.Failed, true)]
    [InlineData(ManualJobState.Running, ManualJobState.Cancelled, false)]
    [InlineData(ManualJobState.StopRequested, ManualJobState.Cancelled, true)]
    [InlineData(ManualJobState.StopRequested, ManualJobState.Done, true)]
    [InlineData(ManualJobState.Done, ManualJobState.Running, false)]
    [InlineData(ManualJobState.Failed, ManualJobState.Done, false)]
    [InlineData(ManualJobState.Cancelled, ManualJobState.Running, false)]
    public void Job_transitions_follow_manual_cancellation_contract(
        ManualJobState current, ManualJobState next, bool expected) =>
        Assert.Equal(expected, ManualJobStateRules.CanTransition(current, next));

    [Theory]
    [InlineData(ManualJobState.Done, true)]
    [InlineData(ManualJobState.Incomplete, true)]
    [InlineData(ManualJobState.Failed, true)]
    [InlineData(ManualJobState.Cancelled, true)]
    [InlineData(ManualJobState.Queued, false)]
    [InlineData(ManualJobState.Running, false)]
    [InlineData(ManualJobState.StopRequested, false)]
    public void Terminal_job_states_are_explicit(ManualJobState state, bool expected) =>
        Assert.Equal(expected, ManualJobStateRules.IsTerminal(state));
}
