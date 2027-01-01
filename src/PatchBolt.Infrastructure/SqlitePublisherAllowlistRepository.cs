using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

public sealed class SqlitePublisherAllowlistRepository : IPublisherAllowlistRepository
{
    private readonly string _connectionString;

    public SqlitePublisherAllowlistRepository(string databasePath)
    {
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            DefaultTimeout = 10
        }.ToString();
        SqliteSchemaInitializer.Initialize(databasePath);
    }

    public async Task<IReadOnlyList<PublisherAllowlistRecord>> GetAllAsync(CancellationToken cancellationToken)
    {
        var records = new List<PublisherAllowlistRecord>();
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, thumbprint, allowed_extensions, added_by, added_utc,
                   updated_by, updated_utc, revoked_utc
            FROM publisher_allowlist
            ORDER BY revoked_utc IS NULL DESC, updated_utc DESC;
            """;
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
            records.Add(Read(reader));
        return records;
    }

    public async Task<PublisherAllowlistRecord> AddAsync(
        string thumbprint, IReadOnlyList<string> allowedExtensions, string actor,
        CancellationToken cancellationToken)
    {
        var normalizedThumbprint = PublisherAllowlistRules.NormalizeThumbprint(thumbprint)
            ?? throw new ArgumentException("Enter a valid SHA-1 or SHA-256 certificate thumbprint.", nameof(thumbprint));
        var extensions = PublisherAllowlistRules.NormalizeExtensions(allowedExtensions)
            ?? throw new ArgumentException("Select one or more supported package extensions without duplicates.", nameof(allowedExtensions));
        ValidateActor(actor);
        var now = DateTimeOffset.UtcNow;
        var id = Guid.NewGuid().ToString("N");

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);
        try
        {
            await using var insert = connection.CreateCommand();
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO publisher_allowlist
                    (id, thumbprint, allowed_extensions, added_by, added_utc, updated_by, updated_utc)
                VALUES ($id, $thumbprint, $extensions, $actor, $now, $actor, $now);
                """;
            insert.Parameters.AddWithValue("$id", id);
            insert.Parameters.AddWithValue("$thumbprint", normalizedThumbprint);
            insert.Parameters.AddWithValue("$extensions", string.Join(",", extensions));
            insert.Parameters.AddWithValue("$actor", actor);
            insert.Parameters.AddWithValue("$now", now.ToString("O"));
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
        catch (SqliteException exception) when (exception.SqliteErrorCode == 19)
        {
            throw new InvalidOperationException("This certificate thumbprint is already active in the publisher allowlist.", exception);
        }

        await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor,
            "Publisher allowlist entry added", $"Certificate {normalizedThumbprint}; extensions {string.Join(", ", extensions)}.",
            now, cancellationToken, $"publisher-allowlist:{id}");
        await transaction.CommitAsync(cancellationToken);
        return new PublisherAllowlistRecord(id, normalizedThumbprint, extensions, actor, now, actor, now, null);
    }

    public async Task<PublisherAllowlistRecord?> UpdateAsync(
        string id, string thumbprint, IReadOnlyList<string> allowedExtensions, string actor,
        CancellationToken cancellationToken)
    {
        var normalizedThumbprint = PublisherAllowlistRules.NormalizeThumbprint(thumbprint)
            ?? throw new ArgumentException("Enter a valid SHA-1 or SHA-256 certificate thumbprint.", nameof(thumbprint));
        var extensions = PublisherAllowlistRules.NormalizeExtensions(allowedExtensions)
            ?? throw new ArgumentException("Select one or more supported package extensions without duplicates.", nameof(allowedExtensions));
        ValidateActor(actor);
        if (!Guid.TryParseExact(id, "N", out _)) return null;
        var now = DateTimeOffset.UtcNow;

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);
        try
        {
            await using var update = connection.CreateCommand();
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE publisher_allowlist
                SET thumbprint = $thumbprint, allowed_extensions = $extensions,
                    updated_by = $actor, updated_utc = $now
                WHERE id = $id AND revoked_utc IS NULL;
                """;
            update.Parameters.AddWithValue("$thumbprint", normalizedThumbprint);
            update.Parameters.AddWithValue("$extensions", string.Join(",", extensions));
            update.Parameters.AddWithValue("$actor", actor);
            update.Parameters.AddWithValue("$now", now.ToString("O"));
            update.Parameters.AddWithValue("$id", id);
            if (await update.ExecuteNonQueryAsync(cancellationToken) != 1)
            {
                await transaction.RollbackAsync(cancellationToken);
                return null;
            }
        }
        catch (SqliteException exception) when (exception.SqliteErrorCode == 19)
        {
            throw new InvalidOperationException("This certificate thumbprint is already active in the publisher allowlist.", exception);
        }

        await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor,
            "Publisher allowlist entry updated", $"Entry {id}; certificate {normalizedThumbprint}; extensions {string.Join(", ", extensions)}.",
            now, cancellationToken, $"publisher-allowlist:{id}");
        await transaction.CommitAsync(cancellationToken);
        return new PublisherAllowlistRecord(id, normalizedThumbprint, extensions, actor, now, actor, now, null);
    }

    public async Task<PublisherAllowlistRecord?> RevokeAsync(
        string id, string actor, CancellationToken cancellationToken)
    {
        ValidateActor(actor);
        if (!Guid.TryParseExact(id, "N", out _)) return null;
        var now = DateTimeOffset.UtcNow;
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);
        await using var update = connection.CreateCommand();
        update.Transaction = transaction;
        update.CommandText = """
            UPDATE publisher_allowlist
            SET revoked_utc = $now, updated_by = $actor, updated_utc = $now
            WHERE id = $id AND revoked_utc IS NULL;
            """;
        update.Parameters.AddWithValue("$now", now.ToString("O"));
        update.Parameters.AddWithValue("$actor", actor);
        update.Parameters.AddWithValue("$id", id);
        if (await update.ExecuteNonQueryAsync(cancellationToken) != 1)
        {
            await transaction.RollbackAsync(cancellationToken);
            return null;
        }

        await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor,
            "Publisher allowlist entry revoked", $"Entry {id} revoked; certificate is no longer active in publisher policy.",
            now, cancellationToken, $"publisher-allowlist:{id}");
        await transaction.CommitAsync(cancellationToken);

        var all = await GetAllAsync(cancellationToken);
        return all.FirstOrDefault(x => x.Id == id);
    }

    private static PublisherAllowlistRecord Read(SqliteDataReader reader)
    {
        var extensions = reader.GetString(2).Split(',', StringSplitOptions.RemoveEmptyEntries);
        return new PublisherAllowlistRecord(reader.GetString(0), reader.GetString(1), extensions,
            reader.GetString(3), DateTimeOffset.Parse(reader.GetString(4), System.Globalization.CultureInfo.InvariantCulture),
            reader.GetString(5), DateTimeOffset.Parse(reader.GetString(6), System.Globalization.CultureInfo.InvariantCulture),
            reader.IsDBNull(7) ? null : DateTimeOffset.Parse(reader.GetString(7), System.Globalization.CultureInfo.InvariantCulture));
    }

    private static void ValidateActor(string actor)
    {
        if (string.IsNullOrWhiteSpace(actor) || actor.Length > 256)
            throw new ArgumentException("A verified authenticated administrator identity is required.", nameof(actor));
    }
}
