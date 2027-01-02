using System.Text.Json;
using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

public sealed record PackageRepositoryCleanupCandidate(string Kind, string RelativePath);
public sealed record PackageRepositoryCleanupPreview(
    string Id, DateTimeOffset CreatedUtc, DateTimeOffset ExpiresUtc, int CandidateCount,
    IReadOnlyList<PackageRepositoryCleanupCandidate> Candidates);
public sealed record PackageRepositoryCleanupResult(string PreviewId, int DeletedCount, int PreservedCount, int AlreadyAbsentCount);

public interface IPackageRepositoryLifecycleService
{
    Task<string> BeginOperationAsync(string operationType, string? artifactSha256,
        string? stagingRelativePath, CancellationToken cancellationToken);
    Task RenewOperationAsync(string operationId, CancellationToken cancellationToken);
    Task CompleteOperationAsync(string operationId, CancellationToken cancellationToken);
    Task<PackageRepositoryCleanupPreview> CreateCleanupPreviewAsync(string actor, CancellationToken cancellationToken);
    Task<PackageRepositoryCleanupResult> ExecuteCleanupAsync(string previewId, string actor, CancellationToken cancellationToken);
}

/// <summary>
/// Cross-instance operation leases and explicitly confirmed cleanup. Each filesystem
/// deletion is preceded by a durable SQLite intent, making interrupted cleanup resumable.
/// </summary>
public sealed class SqlitePackageRepositoryLifecycleService : IPackageRepositoryLifecycleService
{
    private static readonly TimeSpan LeaseDuration = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan PreviewDuration = TimeSpan.FromMinutes(15);
    private readonly string _connectionString;
    private readonly string _root;
    private readonly IPackageRepositoryReconciler _reconciler;

    public SqlitePackageRepositoryLifecycleService(string databasePath, string repositoryRoot)
        : this(databasePath, repositoryRoot, new SqlitePackageRepositoryReconciler(databasePath, repositoryRoot)) { }

    public SqlitePackageRepositoryLifecycleService(string databasePath, string repositoryRoot,
        IPackageRepositoryReconciler reconciler)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(repositoryRoot);
        _root = Path.GetFullPath(repositoryRoot);
        PackageStoragePathGuard.EnsureNoReparsePointInPath(_root);
        _reconciler = reconciler ?? throw new ArgumentNullException(nameof(reconciler));
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath, Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared, DefaultTimeout = 10
        }.ToString();
        SqliteSchemaInitializer.Initialize(databasePath);
    }

    public async Task<string> BeginOperationAsync(string operationType, string? artifactSha256,
        string? stagingRelativePath, CancellationToken cancellationToken)
    {
        if (operationType is not ("Upload" or "IntegrityVerification"))
            throw new ArgumentException("Unsupported package repository operation.", nameof(operationType));
        if (artifactSha256 is not null && !PackageArtifactRules.IsValidSha256(artifactSha256))
            throw new ArgumentException("Invalid artifact digest.", nameof(artifactSha256));
        if (stagingRelativePath is not null && !ValidateStagingPath(stagingRelativePath))
            throw new ArgumentException("Invalid staging path.", nameof(stagingRelativePath));

        var id = Guid.NewGuid().ToString("N");
        var now = DateTimeOffset.UtcNow;
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            INSERT INTO package_repository_operations
                (id, operation_type, artifact_sha256, staging_relative_path,
                 started_utc, heartbeat_utc, expires_utc, state)
            VALUES ($id, $type, $sha, $path, $now, $now, $expires, 'Active');
            """;
        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$type", operationType);
        command.Parameters.AddWithValue("$sha", (object?)artifactSha256?.ToUpperInvariant() ?? DBNull.Value);
        command.Parameters.AddWithValue("$path", (object?)stagingRelativePath ?? DBNull.Value);
        command.Parameters.AddWithValue("$now", now.ToString("O"));
        command.Parameters.AddWithValue("$expires", (now + LeaseDuration).ToString("O"));
        await command.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return id;
    }

    public async Task RenewOperationAsync(string operationId, CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE package_repository_operations
            SET heartbeat_utc = $now, expires_utc = $expires
            WHERE id = $id AND state = 'Active' AND expires_utc > $now;
            """;
        command.Parameters.AddWithValue("$now", now.ToString("O"));
        command.Parameters.AddWithValue("$expires", (now + LeaseDuration).ToString("O"));
        command.Parameters.AddWithValue("$id", operationId);
        if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
            throw new InvalidOperationException("Package repository operation lease expired or is no longer active.");
    }

    public async Task CompleteOperationAsync(string operationId, CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE package_repository_operations
            SET state = 'Completed', heartbeat_utc = $now, expires_utc = $now
            WHERE id = $id AND state = 'Active';
            """;
        command.Parameters.AddWithValue("$now", now.ToString("O"));
        command.Parameters.AddWithValue("$id", operationId);
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<PackageRepositoryCleanupPreview> CreateCleanupPreviewAsync(
        string actor, CancellationToken cancellationToken)
    {
        ValidateActor(actor);
        var report = await _reconciler.ReconcileAsync(cancellationToken);
        if (!report.ScanComplete)
            throw new InvalidOperationException("Repository reconciliation was incomplete; cleanup preview is blocked.");

        var candidates = report.Findings
            .Where(x => x.Kind is "OrphanedContent" or "StagingOlderThan24Hours")
            .Select(x => new PackageRepositoryCleanupCandidate(x.Kind, x.RelativePath))
            .Where(x => IsOwnedCandidate(x) && IsPastRetention(x))
            .DistinctBy(x => x.RelativePath, StringComparer.OrdinalIgnoreCase)
            .Take(1001).ToArray();
        if (candidates.Length > 1000)
            throw new InvalidOperationException("Cleanup candidate limit exceeded; no cleanup preview was created.");

        var now = DateTimeOffset.UtcNow;
        var preview = new PackageRepositoryCleanupPreview(Guid.NewGuid().ToString("N"), now,
            now + PreviewDuration, candidates.Length, candidates);
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);
        await using (var expire = connection.CreateCommand())
        {
            expire.Transaction = transaction;
            expire.CommandText = """
                UPDATE package_repository_operations SET state = 'Abandoned'
                WHERE state = 'Active' AND expires_utc <= $now;
                """;
            expire.Parameters.AddWithValue("$now", now.ToString("O"));
            await expire.ExecuteNonQueryAsync(cancellationToken);
        }
        await using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO package_repository_cleanup_previews
                    (id, requested_by, created_utc, expires_utc, candidates_json, state)
                VALUES ($id, $actor, $created, $expires, $json, 'Pending');
                """;
            insert.Parameters.AddWithValue("$id", preview.Id);
            insert.Parameters.AddWithValue("$actor", actor);
            insert.Parameters.AddWithValue("$created", now.ToString("O"));
            insert.Parameters.AddWithValue("$expires", preview.ExpiresUtc.ToString("O"));
            insert.Parameters.AddWithValue("$json", JsonSerializer.Serialize(candidates));
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
        await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor,
            "Package repository cleanup preview",
            $"Preview {preview.Id}; candidates {preview.CandidateCount}; expires {preview.ExpiresUtc:O}. No files deleted.",
            now, cancellationToken, $"cleanup-preview:{preview.Id}");
        await transaction.CommitAsync(cancellationToken);
        return preview;
    }

    /// <summary>
    /// Executes or resumes an explicitly approved preview. A Deleting item is safe to
    /// retry: if the file is absent, the prior delete completed before a crash; if present,
    /// deletion is retried. No database transaction is held across filesystem I/O.
    /// </summary>
    public async Task<PackageRepositoryCleanupResult> ExecuteCleanupAsync(
        string previewId, string actor, CancellationToken cancellationToken)
    {
        ValidateActor(actor);
        if (!Guid.TryParseExact(previewId, "N", out _))
            throw new ArgumentException("Invalid cleanup preview identifier.", nameof(previewId));

        PackageRepositoryCleanupCandidate[] candidates;
        await using (var connection = new SqliteConnection(_connectionString))
        {
            await connection.OpenAsync(cancellationToken);
            await using var transaction = connection.BeginTransaction(deferred: false);
            string? json = null;
            string? state = null;
            DateTimeOffset expires = DateTimeOffset.MinValue;
            await using (var read = connection.CreateCommand())
            {
                read.Transaction = transaction;
                read.CommandText = """
                    SELECT candidates_json, state, expires_utc
                    FROM package_repository_cleanup_previews WHERE id = $id AND requested_by = $actor;
                    """;
                read.Parameters.AddWithValue("$id", previewId);
                read.Parameters.AddWithValue("$actor", actor);
                await using var reader = await read.ExecuteReaderAsync(cancellationToken);
                if (await reader.ReadAsync(cancellationToken))
                {
                    json = reader.GetString(0);
                    state = reader.GetString(1);
                    expires = DateTimeOffset.Parse(reader.GetString(2), System.Globalization.CultureInfo.InvariantCulture);
                }
            }
            if (json is null || state != "Pending")
                throw new InvalidOperationException("Cleanup preview was not found, is not pending, or belongs to another administrator.");
            var expired = expires <= DateTimeOffset.UtcNow;
            if (expired)
            {
                await using var recovery = connection.CreateCommand();
                recovery.Transaction = transaction;
                recovery.CommandText = """
                    SELECT EXISTS (SELECT 1 FROM package_repository_cleanup_items
                    WHERE preview_id = $id AND state = 'Deleting');
                    """;
                recovery.Parameters.AddWithValue("$id", previewId);
                if (Convert.ToInt32(await recovery.ExecuteScalarAsync(cancellationToken),
                    System.Globalization.CultureInfo.InvariantCulture) != 1)
                    throw new InvalidOperationException("Cleanup preview expired. Create a fresh preview.");
            }

            candidates = JsonSerializer.Deserialize<PackageRepositoryCleanupCandidate[]>(json)
                ?? throw new InvalidDataException("Cleanup preview data is invalid.");
            foreach (var candidate in candidates)
            {
                if (!IsOwnedCandidate(candidate))
                    throw new InvalidDataException("Cleanup preview contains an unowned path.");
                await using var item = connection.CreateCommand();
                item.Transaction = transaction;
                item.CommandText = """
                    INSERT OR IGNORE INTO package_repository_cleanup_items
                        (preview_id, relative_path, kind, state, updated_utc)
                    VALUES ($preview, $path, $kind, 'Pending', $now);
                    """;
                item.Parameters.AddWithValue("$preview", previewId);
                item.Parameters.AddWithValue("$path", candidate.RelativePath);
                item.Parameters.AddWithValue("$kind", candidate.Kind);
                item.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToString("O"));
                await item.ExecuteNonQueryAsync(cancellationToken);
            }
            await transaction.CommitAsync(cancellationToken);
        }

        foreach (var candidate in candidates)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var full = ResolveOwnedPath(candidate.RelativePath);
            PackageStoragePathGuard.EnsureNoReparsePointInPath(full);
            var state = await ReadCleanupItemStateAsync(previewId, candidate.RelativePath, cancellationToken);
            if (state is "Deleted" or "Preserved" or "AlreadyAbsent") continue;

            if (state == "Pending")
            {
                // An expired preview may only finish items whose durable delete intent
                // was already committed; it must not authorize any new deletions.
                if (DateTimeOffset.UtcNow >= DateTimeOffset.Parse(
                    (await ReadPreviewExpiryAsync(previewId, cancellationToken))!,
                    System.Globalization.CultureInfo.InvariantCulture))
                {
                    await using var expiredConnection = new SqliteConnection(_connectionString);
                    await expiredConnection.OpenAsync(cancellationToken);
                    await using var expiredTransaction = expiredConnection.BeginTransaction(deferred: false);
                    await SetCleanupItemStateAsync(expiredConnection, expiredTransaction, previewId,
                        candidate.RelativePath, "Preserved", cancellationToken);
                    await expiredTransaction.CommitAsync(cancellationToken);
                    continue;
                }

                await using var connection = new SqliteConnection(_connectionString);
                await connection.OpenAsync(cancellationToken);
                await using var transaction = connection.BeginTransaction(deferred: false);
                // Recheck expiry while holding SQLite's write reservation. This closes
                // the race where a preview expires after the earlier read but before
                // the durable Deleting intent is committed.
                await using var expiryCheck = connection.CreateCommand();
                expiryCheck.Transaction = transaction;
                expiryCheck.CommandText = "SELECT expires_utc FROM package_repository_cleanup_previews WHERE id = $id AND state = 'Pending';";
                expiryCheck.Parameters.AddWithValue("$id", previewId);
                var expiryValue = (string?)await expiryCheck.ExecuteScalarAsync(cancellationToken);
                if (expiryValue is null || DateTimeOffset.Parse(expiryValue,
                    System.Globalization.CultureInfo.InvariantCulture) <= DateTimeOffset.UtcNow)
                {
                    await SetCleanupItemStateAsync(connection, transaction, previewId, candidate.RelativePath,
                        "Preserved", cancellationToken);
                    await transaction.CommitAsync(cancellationToken);
                    continue;
                }
                if (!IsPastRetention(candidate) ||
                    await HasActiveLeaseOrReferenceAsync(connection, transaction, candidate, cancellationToken))
                {
                    await SetCleanupItemStateAsync(connection, transaction, previewId, candidate.RelativePath,
                        "Preserved", cancellationToken);
                    await transaction.CommitAsync(cancellationToken);
                    continue;
                }

                if (!File.Exists(full))
                {
                    await SetCleanupItemStateAsync(connection, transaction, previewId, candidate.RelativePath,
                        "AlreadyAbsent", cancellationToken);
                    await transaction.CommitAsync(cancellationToken);
                    continue;
                }

                await SetCleanupItemStateAsync(connection, transaction, previewId, candidate.RelativePath,
                    "Deleting", cancellationToken);
                await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor,
                    "Package repository cleanup deletion",
                    $"{candidate.Kind}; {candidate.RelativePath}. Durable intent recorded before filesystem deletion.",
                    DateTimeOffset.UtcNow, cancellationToken, $"repository-path:{candidate.RelativePath}");
                await transaction.CommitAsync(cancellationToken);
                state = "Deleting";
            }

            // Reacquire SQLite's write reservation before the final reference/lease check.
            // Keep this short transaction across File.Delete so lease creation and metadata
            // insertion cannot race the final check. The durable Deleting intent was committed
            // earlier, so a crash/rollback here leaves a retryable journal state.
            await using (var connection = new SqliteConnection(_connectionString))
            {
                await connection.OpenAsync(cancellationToken);
                await using var transaction = connection.BeginTransaction(deferred: false);
                if (await HasActiveLeaseOrReferenceAsync(connection, transaction, candidate, cancellationToken))
                {
                    await SetCleanupItemStateAsync(connection, transaction, previewId, candidate.RelativePath,
                        "Preserved", cancellationToken);
                }
                else
                {
                    PackageStoragePathGuard.EnsureNoReparsePointInPath(full);
                    if (File.Exists(full))
                        File.Delete(full);
                    await SetCleanupItemStateAsync(connection, transaction, previewId, candidate.RelativePath,
                        "Deleted", cancellationToken);
                }
                await transaction.CommitAsync(cancellationToken);
            }
        }

        await using (var connection = new SqliteConnection(_connectionString))
        {
            await connection.OpenAsync(cancellationToken);
            await using var transaction = connection.BeginTransaction(deferred: false);
            await using (var update = connection.CreateCommand())
            {
                update.Transaction = transaction;
                update.CommandText = """
                    UPDATE package_repository_cleanup_previews
                    SET state = 'Completed', completed_utc = $now,
                        result_json = (SELECT json_object(
                            'deleted', SUM(CASE WHEN state = 'Deleted' THEN 1 ELSE 0 END),
                            'preserved', SUM(CASE WHEN state = 'Preserved' THEN 1 ELSE 0 END),
                            'absent', SUM(CASE WHEN state = 'AlreadyAbsent' THEN 1 ELSE 0 END))
                            FROM package_repository_cleanup_items WHERE preview_id = $id)
                    WHERE id = $id AND requested_by = $actor AND state = 'Pending';
                    """;
                update.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToString("O"));
                update.Parameters.AddWithValue("$id", previewId);
                update.Parameters.AddWithValue("$actor", actor);
                await update.ExecuteNonQueryAsync(cancellationToken);
            }
            await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor,
                "Package repository cleanup completed",
                $"Preview {previewId}; cleanup item states persisted and resumable.",
                DateTimeOffset.UtcNow, cancellationToken, $"cleanup-preview:{previewId}");
            await transaction.CommitAsync(cancellationToken);
        }

        await using var resultConnection = new SqliteConnection(_connectionString);
        await resultConnection.OpenAsync(cancellationToken);
        await using var resultCommand = resultConnection.CreateCommand();
        resultCommand.CommandText = """
            SELECT
                SUM(CASE WHEN state = 'Deleted' THEN 1 ELSE 0 END),
                SUM(CASE WHEN state = 'Preserved' THEN 1 ELSE 0 END),
                SUM(CASE WHEN state = 'AlreadyAbsent' THEN 1 ELSE 0 END)
            FROM package_repository_cleanup_items WHERE preview_id = $id;
            """;
        resultCommand.Parameters.AddWithValue("$id", previewId);
        await using var resultReader = await resultCommand.ExecuteReaderAsync(cancellationToken);
        await resultReader.ReadAsync(cancellationToken);
        return new PackageRepositoryCleanupResult(previewId,
            resultReader.IsDBNull(0) ? 0 : resultReader.GetInt32(0),
            resultReader.IsDBNull(1) ? 0 : resultReader.GetInt32(1),
            resultReader.IsDBNull(2) ? 0 : resultReader.GetInt32(2));
    }

    private async Task<string?> ReadPreviewExpiryAsync(string previewId, CancellationToken cancellationToken)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT expires_utc FROM package_repository_cleanup_previews WHERE id = $id;";
        command.Parameters.AddWithValue("$id", previewId);
        return (string?)await command.ExecuteScalarAsync(cancellationToken);
    }

    private async Task<string?> ReadCleanupItemStateAsync(string previewId, string path, CancellationToken cancellationToken)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT state FROM package_repository_cleanup_items WHERE preview_id = $id AND relative_path = $path;";
        command.Parameters.AddWithValue("$id", previewId);
        command.Parameters.AddWithValue("$path", path);
        return (string?)await command.ExecuteScalarAsync(cancellationToken);
    }

    private static async Task SetCleanupItemStateAsync(SqliteConnection connection, SqliteTransaction transaction,
        string previewId, string path, string state, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            UPDATE package_repository_cleanup_items SET state = $state, updated_utc = $now
            WHERE preview_id = $id AND relative_path = $path;
            """;
        command.Parameters.AddWithValue("$state", state);
        command.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToString("O"));
        command.Parameters.AddWithValue("$id", previewId);
        command.Parameters.AddWithValue("$path", path);
        if (await command.ExecuteNonQueryAsync(cancellationToken) != 1)
            throw new InvalidOperationException("Cleanup journal item is missing.");
    }

    private async Task<bool> HasActiveLeaseOrReferenceAsync(SqliteConnection connection,
        SqliteTransaction transaction, PackageRepositoryCleanupCandidate candidate,
        CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow.ToString("O");
        await using (var lease = connection.CreateCommand())
        {
            lease.Transaction = transaction;
            lease.CommandText = """
                SELECT EXISTS (SELECT 1 FROM package_repository_operations
                    WHERE state = 'Active' AND expires_utc > $now
                    AND (staging_relative_path = $path OR artifact_sha256 = $sha));
                """;
            lease.Parameters.AddWithValue("$now", now);
            lease.Parameters.AddWithValue("$path", candidate.RelativePath);
            lease.Parameters.AddWithValue("$sha", (object?)ContentHash(candidate) ?? DBNull.Value);
            if (Convert.ToInt32(await lease.ExecuteScalarAsync(cancellationToken),
                System.Globalization.CultureInfo.InvariantCulture) == 1) return true;
        }
        if (candidate.Kind != "OrphanedContent") return false;
        await using var reference = connection.CreateCommand();
        reference.Transaction = transaction;
        reference.CommandText = "SELECT EXISTS (SELECT 1 FROM package_artifacts WHERE stored_relative_path = $path);";
        reference.Parameters.AddWithValue("$path", candidate.RelativePath);
        return Convert.ToInt32(await reference.ExecuteScalarAsync(cancellationToken),
            System.Globalization.CultureInfo.InvariantCulture) == 1;
    }

    private bool IsPastRetention(PackageRepositoryCleanupCandidate candidate)
    {
        var full = ResolveOwnedPath(candidate.RelativePath);
        if (!File.Exists(full)) return true;
        var lastWrite = new DateTimeOffset(File.GetLastWriteTimeUtc(full), TimeSpan.Zero);
        return DateTimeOffset.UtcNow - lastWrite >= TimeSpan.FromHours(24);
    }

    private bool IsOwnedCandidate(PackageRepositoryCleanupCandidate candidate)
    {
        if (candidate.Kind == "OrphanedContent")
        {
            var parts = candidate.RelativePath.Replace('\\', '/').Split('/');
            return parts.Length == 3 && parts[0] == "sha256" &&
                parts[1].Length == 2 && parts[2].Length == 64 &&
                parts[2].All(Uri.IsHexDigit) &&
                string.Equals(parts[2][..2], parts[1], StringComparison.OrdinalIgnoreCase);
        }
        if (candidate.Kind == "StagingOlderThan24Hours")
            return ValidateStagingPath(candidate.RelativePath);
        return false;
    }

    private bool ValidateStagingPath(string path)
    {
        var normalized = path.Replace('\\', '/');
        var name = normalized.StartsWith(".staging/", StringComparison.Ordinal)
            ? normalized[".staging/".Length..] : string.Empty;
        return name.Length == 37 && name.EndsWith(".part", StringComparison.Ordinal) &&
            Guid.TryParseExact(name[..32], "N", out _);
    }

    private string ResolveOwnedPath(string relativePath)
    {
        var full = Path.GetFullPath(Path.Combine(_root, relativePath.Replace('/', Path.DirectorySeparatorChar)));
        var prefix = _root.EndsWith(Path.DirectorySeparatorChar) ? _root : _root + Path.DirectorySeparatorChar;
        if (!full.StartsWith(prefix, OperatingSystem.IsWindows()
            ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal))
            throw new IOException("Repository cleanup path escapes the configured root.");
        return full;
    }

    private static string? ContentHash(PackageRepositoryCleanupCandidate candidate) =>
        candidate.Kind == "OrphanedContent" ? candidate.RelativePath.Replace('\\', '/').Split('/')[2] : null;

    private static void ValidateActor(string actor)
    {
        if (string.IsNullOrWhiteSpace(actor) || actor.Length > 256)
            throw new ArgumentException("A valid authenticated administrator identity is required.", nameof(actor));
    }
}
