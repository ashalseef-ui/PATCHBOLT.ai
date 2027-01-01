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
        DateOnly? fromDate = null, DateOnly? toDate = null, string? outcome = null)
    {
        take = Math.Clamp(take, 1, 5000);
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, occurred_utc, actor, action, outcome
            FROM audit_events
            WHERE ($actor = '' OR actor LIKE $actor ESCAPE '\')
              AND ($action = '' OR action LIKE $action ESCAPE '\')
              AND ($outcome = '' OR outcome LIKE $outcome ESCAPE '\\')
              AND ($fromDate = '' OR date(occurred_utc) >= $fromDate)
              AND ($toDate = '' OR date(occurred_utc) <= $toDate)
            ORDER BY id DESC
            LIMIT $take;
            """;
        var actorFilter = EscapeLike(actor?.Trim() ?? "");
        var actionFilter = EscapeLike(action?.Trim() ?? "");
        var outcomeFilter = EscapeLike(outcome?.Trim() ?? "");
        command.Parameters.AddWithValue("$actor", actorFilter.Length > 0 ? $"%{actorFilter}%" : "");
        command.Parameters.AddWithValue("$action", actionFilter.Length > 0 ? $"%{actionFilter}%" : "");
        command.Parameters.AddWithValue("$outcome", outcomeFilter.Length > 0 ? $"%{outcomeFilter}%" : "");
        command.Parameters.AddWithValue("$fromDate", fromDate?.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) ?? "");
        command.Parameters.AddWithValue("$toDate", toDate?.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) ?? "");
        command.Parameters.AddWithValue("$take", take);

        var events = new List<AuditEvent>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
            events.Add(new AuditEvent(
                reader.GetInt64(0),
                DateTimeOffset.Parse(reader.GetString(1), System.Globalization.CultureInfo.InvariantCulture),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetString(4)));
        return events;
    }

    private static string EscapeLike(string value) =>
        value.Replace("\\", "\\\\", StringComparison.Ordinal)
             .Replace("%", "\\%", StringComparison.Ordinal)
             .Replace("_", "\\_", StringComparison.Ordinal);
}
