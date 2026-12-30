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
        using var connection = new SqliteConnection(_connectionString);
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            PRAGMA busy_timeout=10000;
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                occurred_utc TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                outcome TEXT NOT NULL
            );
            """;
        command.ExecuteNonQuery();
    }

    public async Task<IReadOnlyList<AuditEvent>> GetRecentAsync(
        int take, string? actor, string? action, CancellationToken cancellationToken)
    {
        take = Math.Clamp(take, 1, 200);
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, occurred_utc, actor, action, outcome
            FROM audit_events
            WHERE ($actor = '' OR actor LIKE $actor ESCAPE '\')
              AND ($action = '' OR action LIKE $action ESCAPE '\')
            ORDER BY id DESC
            LIMIT $take;
            """;
        var actorFilter = EscapeLike(actor?.Trim() ?? "");
        var actionFilter = EscapeLike(action?.Trim() ?? "");
        command.Parameters.AddWithValue("$actor", actorFilter.Length > 0 ? $"%{actorFilter}%" : "");
        command.Parameters.AddWithValue("$action", actionFilter.Length > 0 ? $"%{actionFilter}%" : "");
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
