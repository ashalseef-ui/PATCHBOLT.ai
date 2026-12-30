namespace PatchBolt.Application;

/// <summary>Approved endpoint hardware identity. MachineGuid is weaker fallback evidence.</summary>
public sealed record ApprovedEndpointIdentityBaseline(
    long Id, string Hostname, string AdObjectGuid, string HardwareUuid, string? MachineGuid,
    string ApprovedBy, DateTimeOffset ApprovedUtc, string LifecycleState);

/// <summary>Candidate values from a trusted read-only endpoint probe; never accept browser-supplied values.</summary>
public sealed record EndpointIdentityBaselineApproval(
    string Hostname, string AdObjectGuid, string HardwareUuid, string? MachineGuid, string ApprovedBy);

public interface IEndpointIdentityBaselineRepository
{
    Task<ApprovedEndpointIdentityBaseline?> GetCurrentAsync(string hostname, CancellationToken cancellationToken);
    Task<ApprovedEndpointIdentityBaseline> ApproveAsync(EndpointIdentityBaselineApproval approval, CancellationToken cancellationToken);
    Task<bool> RetireAsync(string hostname, string expectedAdObjectGuid, string actor, CancellationToken cancellationToken);
}
