namespace PatchBolt.Application;

public sealed record DeploymentRequestInput(
    string PackageArtifactId,
    IReadOnlyList<string> Targets,
    IReadOnlyList<string> Updates);

public sealed record DeploymentRequestRecord(
    string Id,
    string PackageArtifactId,
    string RequestedBy,
    DateTimeOffset RequestedUtc,
    string State,
    IReadOnlyList<string> Targets,
    IReadOnlyList<string> Updates,
    IReadOnlyList<string> Blockers,
    string? ReviewedBy,
    DateTimeOffset? ReviewedUtc,
    string? ReviewReason);

public interface IDeploymentRequestRepository
{
    Task<DeploymentRequestRecord> CreateAsync(DeploymentRequestInput input, string actor, CancellationToken cancellationToken);
    Task<IReadOnlyList<DeploymentRequestRecord>> GetRecentAsync(int take, CancellationToken cancellationToken);
    Task<DeploymentRequestRecord?> ApproveAsync(string id, string actor, CancellationToken cancellationToken);
    Task<DeploymentRequestRecord?> RejectAsync(string id, string actor, string reason, CancellationToken cancellationToken);
}

public static class DeploymentRequestRules
{
    public static bool TryValidate(DeploymentRequestInput? input, string? actor, out string error)
    {
        error = "";
        if (input is null || !Guid.TryParseExact(input.PackageArtifactId, "N", out _))
            return Fail("A valid package artifact ID is required.", out error);
        if (string.IsNullOrWhiteSpace(actor) || actor.Trim().Length > 256 || actor.Any(char.IsControl))
            return Fail("A valid authenticated requester identity is required.", out error);
        if (input.Targets is null || input.Targets.Count is < 1 or > 100 ||
            input.Targets.Any(x => !ActiveDirectoryComputerRules.IsValidComputerName(x)) ||
            input.Targets.Distinct(StringComparer.OrdinalIgnoreCase).Count() != input.Targets.Count)
            return Fail("Select 1–100 unique, valid endpoint hostnames.", out error);
        if (input.Updates is null || input.Updates.Count is < 1 or > 500 ||
            input.Updates.Any(x => string.IsNullOrWhiteSpace(x) || x.Length > 256 || x.Any(char.IsControl)) ||
            input.Updates.Distinct(StringComparer.OrdinalIgnoreCase).Count() != input.Updates.Count)
            return Fail("Select 1–500 unique, valid update identifiers.", out error);
        return true;
    }

    public static bool CanApprove(IReadOnlyList<string> blockers, string requester, string approver)
    {
        ArgumentNullException.ThrowIfNull(blockers);
        return blockers.Count == 0 &&
            !string.IsNullOrWhiteSpace(requester) &&
            !string.IsNullOrWhiteSpace(approver) &&
            !string.Equals(requester.Trim(), approver.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    private static bool Fail(string message, out string error) { error = message; return false; }
}
