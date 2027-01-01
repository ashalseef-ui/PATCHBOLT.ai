namespace PatchBolt.Application;

public sealed record AuditEvent(
    long Id,
    DateTimeOffset OccurredUtc,
    string Actor,
    string Action,
    string Outcome);

public interface IAuditReadRepository
{
    Task<IReadOnlyList<AuditEvent>> GetRecentAsync(
        int take, string? actor, string? action, CancellationToken cancellationToken,
        DateOnly? fromDate = null, DateOnly? toDate = null, string? outcome = null);
}
