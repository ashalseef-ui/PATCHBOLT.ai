using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

public sealed class SqliteAuditReadRepository : IAuditReadRepository
{
    private readonly string _connectionString;

    public SqliteAuditReadRepository(string databasePath)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(databasePath))!);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            DefaultTimeout = 10
        }.ToString();
        SqliteSchemaInitializer.Initialize(databasePath);
    }

    public async Task<IReadOnlyList<AuditEvent>> GetRecentAsync(
        int take, string? actor, string? action, CancellationToken cancellationToken,
        DateOnly? fromDate = null, DateOnly? toDate = null, string? outcome = null) =>
        (await QueryAsync(
            new AuditQuery(
                take, actor?.Trim() ?? "", action?.Trim() ?? "", outcome?.Trim() ?? "",
                StartOfUtcDay(fromDate),
                // toDate is an inclusive calendar day; the query bound is exclusive.
                StartOfUtcDay(toDate?.AddDays(1)),
                null),
            cancellationToken)).Events;

    public async Task<AuditPage> QueryAsync(AuditQuery query, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);
        var take = Math.Clamp(query.Take, 1, AuditQueryRules.MaxExportTake);
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        // Timestamps are normalized to UTC millisecond text by SQLite so that stored
        // ISO-8601 values with any offset compare correctly against the bounds.
        command.CommandText = """
            SELECT id, occurred_utc, actor, action, resource, outcome
            FROM audit_events
            WHERE ($actor = '' OR actor LIKE $actor ESCAPE '\')
              AND ($action = '' OR action LIKE $action ESCAPE '\')
              AND ($resource = '' OR resource LIKE $resource ESCAPE '\')
              AND ($outcome = '' OR outcome LIKE $outcome ESCAPE '\')
              AND ($from IS NULL OR strftime('%Y-%m-%dT%H:%M:%f', occurred_utc) >= $from)
              AND ($to IS NULL OR strftime('%Y-%m-%dT%H:%M:%f', occurred_utc) < $to)
              AND ($beforeId IS NULL OR id < $beforeId)
            ORDER BY id DESC
            LIMIT $take;
            """;
        command.Parameters.AddWithValue("$actor", ContainsPattern(query.Actor));
        command.Parameters.AddWithValue("$action", ContainsPattern(query.Action));
        command.Parameters.AddWithValue("$resource", ContainsPattern(query.Resource));
        command.Parameters.AddWithValue("$outcome", ContainsPattern(query.Outcome));
        command.Parameters.AddWithValue("$from", FormatBound(query.FromUtc));
        command.Parameters.AddWithValue("$to", FormatBound(query.ToUtc));
        command.Parameters.AddWithValue("$beforeId", query.BeforeId is { } beforeId ? beforeId : DBNull.Value);
        // One extra row tells the caller whether older matching events exist.
        command.Parameters.AddWithValue("$take", take + 1);

        var events = new List<AuditEvent>(Math.Min(take + 1, 256));
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
            events.Add(new AuditEvent(
                reader.GetInt64(0),
                DateTimeOffset.Parse(reader.GetString(1), System.Globalization.CultureInfo.InvariantCulture),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetString(5)) { Resource = reader.GetString(4) });

        var hasMore = events.Count > take;
        if (hasMore) events.RemoveAt(events.Count - 1);
        return new AuditPage(events, hasMore, hasMore ? events[^1].Id : null);
    }

    private static DateTimeOffset? StartOfUtcDay(DateOnly? day) =>
        day is { } d ? new DateTimeOffset(d.ToDateTime(TimeOnly.MinValue), TimeSpan.Zero) : null;

    private static string ContainsPattern(string? value)
    {
        var escaped = EscapeLike(value?.Trim() ?? "");
        return escaped.Length > 0 ? $"%{escaped}%" : "";
    }

    private static object FormatBound(DateTimeOffset? value) =>
        value is { } instant
            ? instant.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff", System.Globalization.CultureInfo.InvariantCulture)
            : DBNull.Value;

    private static string EscapeLike(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal)
             .Replace("%", "\\%", StringComparison.Ordinal)
             .Replace("_", "\\_", StringComparison.Ordinal);
}
