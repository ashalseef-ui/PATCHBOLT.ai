using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

/// <summary>
/// Stores append-only administrator review notes. Reviews never alter deployment
/// request evidence, clear blockers, or authorize deployment.
/// </summary>
public sealed class SqliteDeploymentRequestReviewRepository
{
    private readonly string _connectionString;

    public SqliteDeploymentRequestReviewRepository(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            ForeignKeys = true,
            DefaultTimeout = 10
        }.ToString();
        SqliteSchemaInitializer.Initialize(databasePath);
    }

    public async Task<DeploymentRequestReviewRecord> AddAsync(
        string requestId,
        DeploymentRequestReviewInput input,
        string actor,
        CancellationToken cancellationToken)
    {
        if (!DeploymentRequestReviewRules.TryValidate(requestId, input, actor, out var error))
            throw new ArgumentException(error, nameof(input));

        var id = Guid.NewGuid().ToString("N");
        var now = DateTimeOffset.UtcNow;
        var normalizedActor = actor.Trim();
        var message = input.Message.Trim();
        var suggestedAction = string.IsNullOrWhiteSpace(input.SuggestedAction)
            ? null
            : input.SuggestedAction.Trim();

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);

        await using (var request = connection.CreateCommand())
        {
            request.Transaction = transaction;
            request.CommandText = "SELECT state FROM deployment_requests WHERE id = $id;";
            request.Parameters.AddWithValue("$id", requestId);
            var state = await request.ExecuteScalarAsync(cancellationToken) as string;
            if (state is null) throw new KeyNotFoundException("Deployment request was not found.");
            if (state is "Approved" or "Rejected")
                throw new InvalidOperationException("A terminal deployment request cannot receive further review entries.");
        }

        await using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO deployment_request_reviews
                    (id, deployment_request_id, actor, outcome, message, suggested_action, created_utc)
                VALUES ($id, $request, $actor, $outcome, $message, $suggested, $created);
                """;
            insert.Parameters.AddWithValue("$id", id);
            insert.Parameters.AddWithValue("$request", requestId);
            insert.Parameters.AddWithValue("$actor", normalizedActor);
            insert.Parameters.AddWithValue("$outcome", input.Outcome);
            insert.Parameters.AddWithValue("$message", message);
            insert.Parameters.AddWithValue("$suggested", (object?)suggestedAction ?? DBNull.Value);
            insert.Parameters.AddWithValue("$created", now.ToString("O"));
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }

        await SqliteAuditTransactionWriter.InsertAsync(
            connection, transaction, normalizedActor, "Deployment request administrator review",
            $"Request {requestId}; outcome {input.Outcome}; message: {message}; suggested action: {suggestedAction ?? "None"}. Review does not change request state or bypass blockers.",
            now, cancellationToken, $"deployment-request:{requestId}");
        await transaction.CommitAsync(cancellationToken);

        return new DeploymentRequestReviewRecord(
            id, requestId, normalizedActor, input.Outcome, message, suggestedAction, now);
    }

    public async Task<IReadOnlyList<DeploymentRequestReviewRecord>> GetRecentAsync(
        string requestId, int take, CancellationToken cancellationToken)
    {
        if (!Guid.TryParseExact(requestId, "N", out _))
            throw new ArgumentException("Invalid deployment request ID.", nameof(requestId));
        if (take is < 1 or > 100) throw new ArgumentOutOfRangeException(nameof(take));

        var records = new List<DeploymentRequestReviewRecord>();
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, deployment_request_id, actor, outcome, message, suggested_action, created_utc
            FROM deployment_request_reviews
            WHERE deployment_request_id = $request
            ORDER BY created_utc DESC, id DESC
            LIMIT $take;
            """;
        command.Parameters.AddWithValue("$request", requestId);
        command.Parameters.AddWithValue("$take", take);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
            records.Add(new DeploymentRequestReviewRecord(
                reader.GetString(0), reader.GetString(1), reader.GetString(2),
                reader.GetString(3), reader.GetString(4),
                reader.IsDBNull(5) ? null : reader.GetString(5),
                DateTimeOffset.Parse(reader.GetString(6), System.Globalization.CultureInfo.InvariantCulture)));
        return records;
    }
}
