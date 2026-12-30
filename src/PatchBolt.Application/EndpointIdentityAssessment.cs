namespace PatchBolt.Application;

public enum EndpointIdentityDecision
{
    Verified,
    Mismatch,
    Unverifiable,
    EnrollmentRequired,
    WeakMatchRequiresApproval
}

public sealed record EndpointIdentityBaseline(
    string Hostname,
    string AdObjectGuid,
    string? HardwareUuid,
    string? MachineGuid);

public sealed record EndpointIdentityObservation(
    string Hostname,
    string AdObjectGuid,
    string? HardwareUuid,
    string? MachineGuid);

public sealed record EndpointIdentityAssessment(
    EndpointIdentityDecision Decision,
    string Reason);

public static class EndpointIdentityAssessmentRules
{
    public static EndpointIdentityAssessment Assess(
        EndpointIdentityBaseline baseline, EndpointIdentityObservation observation)
    {
        ArgumentNullException.ThrowIfNull(baseline);
        ArgumentNullException.ThrowIfNull(observation);

        if (!string.Equals(baseline.Hostname, observation.Hostname, StringComparison.OrdinalIgnoreCase))
            return new(EndpointIdentityDecision.Mismatch, "Observed endpoint hostname does not match the selected inventory record.");

        if (!Guid.TryParse(baseline.AdObjectGuid, out var expectedAd) ||
            !Guid.TryParse(observation.AdObjectGuid, out var observedAd))
            return new(EndpointIdentityDecision.Unverifiable, "A valid AD object GUID is required from both the baseline and current observation.");

        if (expectedAd != observedAd)
            return new(EndpointIdentityDecision.Mismatch, "AD object GUID changed.");

        var expectedHardware = HardwareIdentityRules.NormalizeHardwareUuid(baseline.HardwareUuid);
        var observedHardware = HardwareIdentityRules.NormalizeHardwareUuid(observation.HardwareUuid);
        if (expectedHardware is not null)
        {
            if (observedHardware is null)
                return new(EndpointIdentityDecision.Unverifiable, "Current hardware UUID is missing or invalid.");
            return string.Equals(expectedHardware, observedHardware, StringComparison.OrdinalIgnoreCase)
                ? new(EndpointIdentityDecision.Verified, "AD object GUID and hardware UUID match the recorded baseline.")
                : new(EndpointIdentityDecision.Mismatch, "Hardware UUID changed.");
        }

        var expectedMachine = HardwareIdentityRules.NormalizeMachineGuid(baseline.MachineGuid);
        var observedMachine = HardwareIdentityRules.NormalizeMachineGuid(observation.MachineGuid);
        if (expectedMachine is not null && observedMachine is not null &&
            string.Equals(expectedMachine, observedMachine, StringComparison.OrdinalIgnoreCase))
            return new(EndpointIdentityDecision.WeakMatchRequiresApproval,
                "Only MachineGuid matches. This is not hardware UUID proof and requires explicit enrollment approval.");

        return new(EndpointIdentityDecision.EnrollmentRequired,
            "No trusted hardware UUID baseline exists. First-time identity enrollment requires explicit approval.");
    }
}
