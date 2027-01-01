using Microsoft.Data.Sqlite;

namespace PatchBolt.Infrastructure;

internal static class SqliteAuditTransactionWriter
{
    public static async Task InsertAsync(
        SqliteConnection connection, SqliteTransaction transaction,
        string actor, string action, string outcome, DateTimeOffset occurredUtc,
        CancellationToken cancellationToken, string? resource = null)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO audit_events (occurred_utc, actor, action, resource, outcome)
            VALUES ($occurred, $actor, $action, $resource, $outcome);
            """;
        command.Parameters.AddWithValue("$occurred", occurredUtc.ToString("O"));
        command.Parameters.AddWithValue("$actor", actor.Length > 256 ? actor[..256] : actor);
        command.Parameters.AddWithValue("$action", action.Length > 128 ? action[..128] : action);
        var safeResource = resource?.Trim() ?? "";
        command.Parameters.AddWithValue("$resource", safeResource.Length > 256 ? safeResource[..256] : safeResource);
        command.Parameters.AddWithValue("$outcome", outcome.Length > 2000 ? outcome[..2000] : outcome);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }
}
