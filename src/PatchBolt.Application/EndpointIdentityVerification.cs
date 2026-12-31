namespace PatchBolt.Application;

public sealed record CurrentDirectoryEndpointIdentity(
    string Hostname, string AdObjectGuid, string Domain, string DistinguishedName);

public interface IActiveDirectoryIdentityReader
{
    /// <summary>Re-reads one enabled computer object from AD; never trusts browser-supplied identity values.</summary>
    Task<CurrentDirectoryEndpointIdentity?> ReadCurrentAsync(
        string hostname, string searchBase, CancellationToken cancellationToken);
}

public sealed record EndpointIdentityVerificationResult(
    string Hostname, EndpointIdentityDecision Decision, string Reason,
    string? CurrentAdObjectGuid, long? BaselineId, DateTimeOffset? ProbeCollectedUtc);

public sealed class EndpointIdentityVerificationService
{
    private readonly IActiveDirectoryIdentityReader _directory;
    private readonly IDeviceReadRepository _inventory;
    private readonly IEndpointIdentityBaselineRepository _baselines;
    private readonly IEndpointIdentityProbe _probe;

    public EndpointIdentityVerificationService(
        IActiveDirectoryIdentityReader directory,
        IDeviceReadRepository inventory,
        IEndpointIdentityBaselineRepository baselines,
        IEndpointIdentityProbe probe)
    {
        _directory = directory;
        _inventory = inventory;
        _baselines = baselines;
        _probe = probe;
    }

    public async Task<EndpointIdentityVerificationResult> VerifyAsync(
        string hostname, string searchBase, CancellationToken cancellationToken)
    {
        var name = NormalizeHostname(hostname);
        var currentDirectoryIdentity = await _directory.ReadCurrentAsync(name, searchBase, cancellationToken);
        if (currentDirectoryIdentity is null)
            return new(name, EndpointIdentityDecision.Mismatch,
                "No enabled Active Directory computer object was found for this hostname.", null, null, null);

        if (!string.Equals(currentDirectoryIdentity.Hostname, name, StringComparison.OrdinalIgnoreCase))
            return new(name, EndpointIdentityDecision.Mismatch,
                "Active Directory returned a different computer name for the requested hostname.",
                currentDirectoryIdentity.AdObjectGuid, null, null);

        if (string.IsNullOrWhiteSpace(currentDirectoryIdentity.Domain))
            return new(name, EndpointIdentityDecision.Unverifiable,
                "Active Directory did not provide a trustworthy domain value.", currentDirectoryIdentity.AdObjectGuid, null, null);

        if (!Guid.TryParse(currentDirectoryIdentity.AdObjectGuid, out var currentGuid))
            return new(name, EndpointIdentityDecision.Unverifiable,
                "Active Directory returned an invalid object GUID.", null, null, null);

        if (!await CurrentInventoryIdentityGuard.MatchesAsync(_inventory, name, currentGuid.ToString("D"), cancellationToken))
            return new(name, EndpointIdentityDecision.Mismatch,
                "The current imported inventory identity does not match the fresh Active Directory object GUID. Refresh inventory before probing.", currentGuid.ToString("D"), null, null);

        var baseline = await _baselines.GetCurrentAsync(name, cancellationToken);
        if (baseline is null)
            return new(name, EndpointIdentityDecision.EnrollmentRequired,
                "No approved hardware identity baseline exists. Administrator enrollment is required.", currentGuid.ToString("D"), null, null);

        if (!Guid.TryParse(baseline.AdObjectGuid, out var baselineGuid) || baselineGuid != currentGuid)
            return new(name, EndpointIdentityDecision.Mismatch,
                "The current Active Directory object GUID differs from the approved identity baseline.", currentGuid.ToString("D"), baseline.Id, null);

        // Endpoint contact occurs only after the current directory identity and approved baseline agree.
        var observation = await _probe.ProbeAsync(name, cancellationToken);

        // A directory or inventory change during the remote probe invalidates the observation.
        var finalDirectoryIdentity = await _directory.ReadCurrentAsync(name, searchBase, cancellationToken);
        if (finalDirectoryIdentity is null ||
            !string.Equals(finalDirectoryIdentity.Hostname, name, StringComparison.OrdinalIgnoreCase) ||
            !Guid.TryParse(finalDirectoryIdentity.AdObjectGuid, out var finalGuid) ||
            finalGuid != currentGuid ||
            !string.Equals(finalDirectoryIdentity.Domain, currentDirectoryIdentity.Domain, StringComparison.OrdinalIgnoreCase) ||
            !await CurrentInventoryIdentityGuard.MatchesAsync(_inventory, name, finalGuid.ToString("D"), cancellationToken))
            return new(name, EndpointIdentityDecision.Mismatch,
                "Active Directory or imported inventory identity changed during verification. Discard this probe result and retry.",
                finalDirectoryIdentity?.AdObjectGuid, baseline.Id, observation.CollectedUtc);

        // An administrator may retire or replace the approved baseline while the endpoint is being probed.
        // Re-read it after the probe so an observation cannot be accepted against a stale approval.
        var finalBaseline = await _baselines.GetCurrentAsync(name, cancellationToken);
        if (finalBaseline is null ||
            finalBaseline.Id != baseline.Id ||
            !string.Equals(finalBaseline.Hostname, baseline.Hostname, StringComparison.OrdinalIgnoreCase) ||
            !Guid.TryParse(finalBaseline.AdObjectGuid, out var finalBaselineGuid) ||
            finalBaselineGuid != currentGuid ||
            !string.Equals(finalBaseline.HardwareUuid, baseline.HardwareUuid, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(finalBaseline.MachineGuid, baseline.MachineGuid, StringComparison.OrdinalIgnoreCase))
            return new(name, EndpointIdentityDecision.Mismatch,
                "The approved endpoint identity baseline changed or was retired during verification. Discard this probe result and retry.",
                finalGuid.ToString("D"), finalBaseline?.Id, observation.CollectedUtc);

        var assessment = EndpointIdentityProbeAssessmentRules.Assess(
            new EndpointIdentityBaseline(finalBaseline.Hostname, finalBaseline.AdObjectGuid, finalBaseline.HardwareUuid, finalBaseline.MachineGuid),
            finalGuid.ToString("D"), finalDirectoryIdentity.Domain, observation);

        return new(name, assessment.Decision, assessment.Reason,
            finalGuid.ToString("D"), baseline.Id, observation.CollectedUtc);
    }

    private static string NormalizeHostname(string value)
    {
        if (string.IsNullOrWhiteSpace(value))
            throw new ArgumentException("A hostname is required.", nameof(value));
        var name = value.Trim();
        if (name.Length > 63 || name.Any(char.IsWhiteSpace) ||
            name.Any(c => !(char.IsAsciiLetterOrDigit(c) || c == '-')) || name[0] == '-' || name[^1] == '-')
            throw new ArgumentException("Hostname contains unsupported characters or exceeds 63 characters.", nameof(value));
        return name;
    }
}
