using System.Globalization;

namespace PatchBolt.Application;

public sealed record AuditEvent(
    long Id,
    DateTimeOffset OccurredUtc,
    string Actor,
    string Action,
    string Outcome)
{
    public string Resource { get; init; } = "";
}

/// <summary>
/// Validated, bounded audit history query. Instances are created only through
/// <see cref="AuditQueryRules.TryCreate"/> so the list and export endpoints
/// always apply identical filter semantics.
/// </summary>
public sealed record AuditQuery(
    int Take,
    string Actor,
    string Action,
    string Outcome,
    DateTimeOffset? FromUtc,
    DateTimeOffset? ToUtc,
    long? BeforeId)
{
    public string Resource { get; init; } = "";
    public static AuditQuery Recent(int take, string? actor = null, string? action = null) =>
        new(Math.Clamp(take, 1, AuditQueryRules.MaxExportTake), actor?.Trim() ?? "", action?.Trim() ?? "", "", null, null, null);
}

public sealed record AuditPage(
    IReadOnlyList<AuditEvent> Events,
    bool HasMore,
    long? NextBeforeId);

public interface IAuditReadRepository
{
    /// <summary>Returns up to <see cref="AuditQuery.Take"/> matching events, newest first.</summary>
    Task<AuditPage> QueryAsync(AuditQuery query, CancellationToken cancellationToken);

    Task<IReadOnlyList<AuditEvent>> GetRecentAsync(
        int take, string? actor, string? action, CancellationToken cancellationToken,
        DateOnly? fromDate = null, DateOnly? toDate = null, string? outcome = null);
}

public static class AuditQueryRules
{
    public const int MaxPageTake = 200;
    public const int DefaultPageTake = 100;
    public const int MaxExportTake = 5000;
    public const int DefaultExportTake = 1000;
    public const int MaxActorLength = 256;
    public const int MaxActionLength = 128;
    public const int MaxOutcomeFilterLength = 256;
    public const int MaxResourceLength = 256;

    private static readonly DateTimeOffset MinimumDate = new(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
    private static readonly DateTimeOffset MaximumDate = new(2100, 1, 1, 0, 0, 0, TimeSpan.Zero);

    /// <summary>
    /// Validates raw request values. <paramref name="from"/> is inclusive and
    /// <paramref name="to"/> is exclusive; both are ISO-8601 instants or dates.
    /// Values without an offset are treated as UTC.
    /// </summary>
    public static bool TryCreate(
        int? take, int defaultTake, int maxTake,
        string? actor, string? action, string? outcome,
        string? from, string? to, long? beforeId,
        string? resource,
        out AuditQuery query, out string error)
    {
        query = AuditQuery.Recent(1);
        error = "";
        var limit = take ?? defaultTake;
        if (limit < 1 || limit > maxTake)
            return Fail($"Audit result limit must be between 1 and {maxTake}.", out error);

        actor = actor?.Trim() ?? "";
        action = action?.Trim() ?? "";
        outcome = outcome?.Trim() ?? "";
        resource = resource?.Trim() ?? "";
        if (actor.Length > MaxActorLength || action.Length > MaxActionLength || outcome.Length > MaxOutcomeFilterLength || resource.Length > MaxResourceLength)
            return Fail("Audit filters are too long.", out error);
        if (HasControlCharacters(actor) || HasControlCharacters(action) || HasControlCharacters(outcome) || HasControlCharacters(resource))
            return Fail("Audit filters must not contain control characters.", out error);

        if (!TryParseInstant(from, out var fromUtc))
            return Fail("The audit 'from' date is not a valid ISO-8601 date or time.", out error);
        if (!TryParseInstant(to, out var toUtc))
            return Fail("The audit 'to' date is not a valid ISO-8601 date or time.", out error);
        if (fromUtc is { } f && (f < MinimumDate || f > MaximumDate) ||
            toUtc is { } t && (t < MinimumDate || t > MaximumDate))
            return Fail("Audit dates must be between 2000-01-01 and 2100-01-01 UTC.", out error);
        if (fromUtc is not null && toUtc is not null && fromUtc >= toUtc)
            return Fail("The audit 'from' date must be earlier than the 'to' date.", out error);

        if (beforeId is < 1)
            return Fail("The audit page cursor must be a positive event id.", out error);

        query = new AuditQuery(limit, actor, action, outcome, fromUtc, toUtc, beforeId) { Resource = resource };
        return true;
    }

    private static bool TryParseInstant(string? value, out DateTimeOffset? instant)
    {
        instant = null;
        if (string.IsNullOrWhiteSpace(value)) return true;
        value = value.Trim();
        if (value.Length > 40) return false;
        if (!DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal, out var parsed))
            return false;
        instant = parsed.ToUniversalTime();
        return true;
    }

    private static bool HasControlCharacters(string value) => value.Any(char.IsControl);

    private static bool Fail(string message, out string error)
    {
        error = message;
        return false;
    }
}
