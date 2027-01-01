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

        SqliteSchemaInitializer.Initialize(databasePath);
    }

    public async Task WriteAsync(string actor, string action, string outcome, CancellationToken cancellationToken, string? resource = null)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO audit_events (occurred_utc, actor, action, resource, outcome)
            VALUES ($occurred, $actor, $action, $resource, $outcome);
            """;
        command.Parameters.AddWithValue("$occurred", DateTimeOffset.UtcNow.ToString("O"));
        command.Parameters.AddWithValue("$actor", actor.Length > 256 ? actor[..256] : actor);
        command.Parameters.AddWithValue("$action", action.Length > 128 ? action[..128] : action);
        var safeResource = resource?.Trim() ?? "";
        command.Parameters.AddWithValue("$resource", safeResource.Length > 256 ? safeResource[..256] : safeResource);
        command.Parameters.AddWithValue("$outcome", outcome.Length > 2000 ? outcome[..2000] : outcome);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }
}
