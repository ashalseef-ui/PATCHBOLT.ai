using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

public sealed class SqliteAuditWriter : IAuditWriter
{
    private readonly string _connectionString;

    public SqliteAuditWriter(string databasePath)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(databasePath))!);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            DefaultTimeout = 10
        }.ToString();

        // Audit can be the first database consumer on a request, so initialize its table independently.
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

    public async Task WriteAsync(string actor, string action, string outcome, CancellationToken cancellationToken)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO audit_events (occurred_utc, actor, action, outcome)
            VALUES ($occurred, $actor, $action, $outcome);
            """;
        command.Parameters.AddWithValue("$occurred", DateTimeOffset.UtcNow.ToString("O"));
        command.Parameters.AddWithValue("$actor", actor.Length > 256 ? actor[..256] : actor);
        command.Parameters.AddWithValue("$action", action.Length > 128 ? action[..128] : action);
        command.Parameters.AddWithValue("$outcome", outcome.Length > 2000 ? outcome[..2000] : outcome);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }
}
