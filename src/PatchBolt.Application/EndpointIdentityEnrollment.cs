namespace PatchBolt.Application;

public sealed record EndpointIdentityEnrollmentResult(
    ApprovedEndpointIdentityBaseline Baseline, string Domain, DateTimeOffset ProbeCollectedUtc);

/// <summary>
/// Explicit enrollment use-case. Candidate identity is obtained only from the trusted probe;
/// the browser never supplies hardware UUID or MachineGuid values.
/// </summary>
public sealed class EndpointIdentityEnrollmentService
{
    private readonly IActiveDirectoryIdentityReader _directory;
    private readonly IDeviceReadRepository _inventory;
    private readonly IEndpointIdentityBaselineRepository _baselines;
    private readonly IEndpointIdentityProbe _probe;

    public EndpointIdentityEnrollmentService(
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

    public async Task<EndpointIdentityEnrollmentResult> EnrollAsync(
        string hostname, string searchBase, string authenticatedApprover, CancellationToken cancellationToken)
    {
        var name = NormalizeHostname(hostname);
        if (string.IsNullOrWhiteSpace(authenticatedApprover) || authenticatedApprover.Trim().Length > 256)
            throw new ArgumentException("An authenticated administrator identity is required.", nameof(authenticatedApprover));

        var existing = await _baselines.GetCurrentAsync(name, cancellationToken);
        if (existing is not null)
            throw new InvalidOperationException("A current identity baseline already exists. Retire it explicitly before re-enrollment.");

        var initialDirectoryIdentity = await ReadAndValidateDirectoryIdentityAsync(name, searchBase, cancellationToken);
        if (!await CurrentInventoryIdentityGuard.MatchesAsync(_inventory, name, initialDirectoryIdentity.AdObjectGuid, cancellationToken))
            throw new InvalidOperationException("The current imported inventory identity does not match Active Directory. Refresh inventory before enrollment.");

        var observation = await _probe.ProbeAsync(name, cancellationToken);
        ValidateProbeCandidate(name, initialDirectoryIdentity.Domain, observation);

        // Re-query AD after the remote probe. If the object was replaced while the probe ran,
        // do not persist identity evidence against the stale directory object.
        var finalDirectoryIdentity = await ReadAndValidateDirectoryIdentityAsync(name, searchBase, cancellationToken);
        if (!await CurrentInventoryIdentityGuard.MatchesAsync(_inventory, name, finalDirectoryIdentity.AdObjectGuid, cancellationToken))
            throw new InvalidOperationException("The imported inventory identity changed during enrollment. No baseline was saved.");

        if (!Guid.TryParse(initialDirectoryIdentity.AdObjectGuid, out var initialGuid) ||
            !Guid.TryParse(finalDirectoryIdentity.AdObjectGuid, out var finalGuid) ||
            initialGuid != finalGuid ||
            !string.Equals(initialDirectoryIdentity.Domain, finalDirectoryIdentity.Domain, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The Active Directory identity changed during enrollment. No baseline was saved; retry after reviewing inventory.");

        var baseline = await _baselines.ApproveAsync(new EndpointIdentityBaselineApproval(
            name, finalGuid.ToString("D"), observation.HardwareUuid!, observation.MachineGuid,
            authenticatedApprover.Trim()), cancellationToken);

        return new EndpointIdentityEnrollmentResult(baseline, finalDirectoryIdentity.Domain, observation.CollectedUtc);
    }

    private async Task<CurrentDirectoryEndpointIdentity> ReadAndValidateDirectoryIdentityAsync(
        string hostname, string searchBase, CancellationToken cancellationToken)
    {
        var current = await _directory.ReadCurrentAsync(hostname, searchBase, cancellationToken);
        if (current is null)
            throw new InvalidOperationException("No enabled Active Directory computer object was found. Enrollment refused.");
        if (!string.Equals(current.Hostname, hostname, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Active Directory returned a different hostname. Enrollment refused.");
        if (!Guid.TryParse(current.AdObjectGuid, out var guid))
            throw new InvalidOperationException("Active Directory returned an invalid object GUID. Enrollment refused.");
        if (string.IsNullOrWhiteSpace(current.Domain))
            throw new InvalidOperationException("Active Directory domain could not be established. Enrollment refused.");
        return current with { AdObjectGuid = guid.ToString("D"), Domain = current.Domain.Trim() };
    }

    private static void ValidateProbeCandidate(
        string hostname, string expectedDomain, EndpointIdentityProbeResult observation)
    {
        ArgumentNullException.ThrowIfNull(observation);
        var now = DateTimeOffset.UtcNow;
        if (observation.CollectedUtc < now.AddMinutes(-5) || observation.CollectedUtc > now.AddMinutes(2))
            throw new InvalidOperationException("The endpoint identity observation is stale or has an implausible future timestamp.");
        if (!string.Equals(hostname, observation.ComputerName, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The responding endpoint hostname does not match the requested hostname.");
        if (!string.Equals(expectedDomain, observation.Domain, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("The responding endpoint domain does not match the current Active Directory domain.");
        if (HardwareIdentityRules.NormalizeHardwareUuid(observation.HardwareUuid) is null)
            throw new InvalidOperationException("A valid hardware UUID is required for identity enrollment. MachineGuid alone is not sufficient.");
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
