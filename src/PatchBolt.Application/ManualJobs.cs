namespace PatchBolt.Application;

public sealed record ManualJobTarget(
    string Hostname,
    string AdObjectGuid,
    ManualJobState State,
    DateTimeOffset CreatedUtc,
    DateTimeOffset? StartedUtc,
    DateTimeOffset? FinishedUtc,
    int ProgressPercent,
    string ProgressMessage,
    string Outcome);

public sealed record ManualJob(
    string Id,
    ManualJobType Type,
    ManualJobState State,
    string RequestedBy,
    DateTimeOffset CreatedUtc,
    DateTimeOffset? StartedUtc,
    DateTimeOffset? FinishedUtc,
    string CorrelationId,
    string Outcome,
    IReadOnlyList<ManualJobTarget> Targets);

public sealed record ManualJobAdminFilter(
    int Take,
    int Skip,
    ManualJobType? Type,
    ManualJobState? State,
    DateTimeOffset? CreatedFromUtc,
    DateTimeOffset? CreatedBeforeUtc,
    string? Actor,
    string? Target,
    string? Search);

public interface IManualJobRepository
{
    Task<ManualJob> CreateAsync(
        ManualJobType type, string requestedBy,
        IReadOnlyList<(string Hostname, string AdObjectGuid)> targets,
        CancellationToken cancellationToken);

    Task<ManualJob> CreateForCurrentInventoryAsync(
        ManualJobType type, string requestedBy,
        IReadOnlyList<(string Hostname, string AdObjectGuid)> targets,
        CancellationToken cancellationToken);

    Task<ManualJob?> GetAsync(string id, CancellationToken cancellationToken);

    Task<IReadOnlyList<ManualJob>> GetRecentAsync(int take, string? requestedBy, CancellationToken cancellationToken);

    Task<IReadOnlyList<ManualJob>> SearchAsync(ManualJobAdminFilter filter, CancellationToken cancellationToken);

    Task<bool> TryTransitionAsync(
        string id, ManualJobState expectedState, ManualJobState nextState,
        string outcome, CancellationToken cancellationToken);

    Task<bool> TryTransitionAsync(
        string id, ManualJobState expectedState, ManualJobState nextState,
        string actor, string outcome, CancellationToken cancellationToken);
    Task<bool> TryTransitionTargetAsync(
        string jobId, string hostname, ManualJobState expectedState, ManualJobState nextState,
        string actor, string outcome, CancellationToken cancellationToken);
    Task<bool> UpdateTargetProgressAsync(
        string jobId, string hostname, int progressPercent, string progressMessage,
        CancellationToken cancellationToken);
}
