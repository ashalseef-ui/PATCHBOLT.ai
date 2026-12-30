using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class EndpointIdentityAssessmentTests
{
    private const string AdGuid = "11111111-2222-3333-4444-555555555555";
    private const string HardwareUuid = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    private const string MachineGuid = "99999999-8888-7777-6666-555555555555";

    [Fact]
    public void Matching_ad_guid_and_hardware_uuid_is_verified()
    {
        var result = EndpointIdentityAssessmentRules.Assess(
            new("PC-01", AdGuid, HardwareUuid, MachineGuid),
            new("pc-01", AdGuid, HardwareUuid, MachineGuid));
        Assert.Equal(EndpointIdentityDecision.Verified, result.Decision);
    }

    [Fact]
    public void Changed_ad_guid_fails_closed()
    {
        var result = EndpointIdentityAssessmentRules.Assess(
            new("PC-01", AdGuid, HardwareUuid, MachineGuid),
            new("PC-01", Guid.NewGuid().ToString("D"), HardwareUuid, MachineGuid));
        Assert.Equal(EndpointIdentityDecision.Mismatch, result.Decision);
    }

    [Fact]
    public void Changed_hardware_uuid_fails_closed_even_when_ad_guid_matches()
    {
        var result = EndpointIdentityAssessmentRules.Assess(
            new("PC-01", AdGuid, HardwareUuid, MachineGuid),
            new("PC-01", AdGuid, Guid.NewGuid().ToString("D"), MachineGuid));
        Assert.Equal(EndpointIdentityDecision.Mismatch, result.Decision);
    }

    [Fact]
    public void Missing_current_hardware_uuid_is_unverifiable()
    {
        var result = EndpointIdentityAssessmentRules.Assess(
            new("PC-01", AdGuid, HardwareUuid, MachineGuid),
            new("PC-01", AdGuid, null, MachineGuid));
        Assert.Equal(EndpointIdentityDecision.Unverifiable, result.Decision);
    }

    [Fact]
    public void Machine_guid_only_match_is_not_accepted_as_hardware_verification()
    {
        var result = EndpointIdentityAssessmentRules.Assess(
            new("PC-01", AdGuid, null, MachineGuid),
            new("PC-01", AdGuid, null, MachineGuid));
        Assert.Equal(EndpointIdentityDecision.WeakMatchRequiresApproval, result.Decision);
    }

    [Fact]
    public void Missing_baseline_requires_explicit_enrollment()
    {
        var result = EndpointIdentityAssessmentRules.Assess(
            new("PC-01", AdGuid, null, null),
            new("PC-01", AdGuid, HardwareUuid, MachineGuid));
        Assert.Equal(EndpointIdentityDecision.EnrollmentRequired, result.Decision);
    }

    [Fact]
    public void Hostname_mismatch_fails_closed_before_identity_comparison()
    {
        var result = EndpointIdentityAssessmentRules.Assess(
            new("PC-01", AdGuid, HardwareUuid, MachineGuid),
            new("PC-02", AdGuid, HardwareUuid, MachineGuid));
        Assert.Equal(EndpointIdentityDecision.Mismatch, result.Decision);
    }
}
