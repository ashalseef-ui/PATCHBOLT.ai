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

/// <summary>Cross-instance upload/verification leases and explicitly confirmed, path-scoped cleanup.</summary>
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
        var json = JsonSerializer.Serialize(candidates);
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);
        await using (var expire = connection.CreateCommand())
        {
            expire.Transaction = transaction;
            expire.CommandText = """
                UPDATE package_repository_operations
                SET state = 'Abandoned'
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
            insert.Parameters.AddWithValue("$json", json);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }
        await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor,
            "Package repository cleanup preview",
            $"Preview {preview.Id}; candidates {preview.CandidateCount}; expires {preview.ExpiresUtc:O}. No files deleted.",
            now, cancellationToken, $"cleanup-preview:{preview.Id}");
        await transaction.CommitAsync(cancellationToken);
        return preview;
    }

    public async Task<PackageRepositoryCleanupResult> ExecuteCleanupAsync(
        string previewId, string actor, CancellationToken cancellationToken)
    {
        ValidateActor(actor);
        if (!Guid.TryParseExact(previewId, "N", out _))
            throw new ArgumentException("Invalid cleanup preview identifier.", nameof(previewId));

        await using var connection = new SqliteConnection(_connectionString);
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
                FROM package_repository_cleanup_previews
                WHERE id = $id AND requested_by = $actor;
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
        if (expires <= DateTimeOffset.UtcNow)
            throw new InvalidOperationException("Cleanup preview expired. Create a fresh preview.");

        var candidates = JsonSerializer.Deserialize<PackageRepositoryCleanupCandidate[]>(json)
            ?? throw new InvalidDataException("Cleanup preview data is invalid.");
        var deleted = 0;
        var preserved = 0;
        var absent = 0;
        foreach (var candidate in candidates)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!IsOwnedCandidate(candidate))
                throw new InvalidDataException("Cleanup preview contains an unowned path.");
            var full = ResolveOwnedPath(candidate.RelativePath);
            PackageStoragePathGuard.EnsureNoReparsePointInPath(full);
            if (!IsPastRetention(candidate) ||
                await HasActiveLeaseOrReferenceAsync(connection, transaction, candidate, cancellationToken))
            {
                preserved++;
                continue;
            }
            if (!File.Exists(full)) { absent++; continue; }
            File.Delete(full);
            deleted++;
            await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor,
                "Package repository cleanup deletion",
                $"{candidate.Kind}; {candidate.RelativePath}.",
                DateTimeOffset.UtcNow, cancellationToken, $"repository-path:{candidate.RelativePath}");
        }

        var now = DateTimeOffset.UtcNow;
        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE package_repository_cleanup_previews
                SET state = 'Completed', completed_utc = $now,
                    result_json = $result
                WHERE id = $id AND state = 'Pending';
                """;
            update.Parameters.AddWithValue("$now", now.ToString("O"));
            update.Parameters.AddWithValue("$result", JsonSerializer.Serialize(new { deleted, preserved, absent }));
            update.Parameters.AddWithValue("$id", previewId);
            if (await update.ExecuteNonQueryAsync(cancellationToken) != 1)
                throw new InvalidOperationException("Cleanup preview changed while cleanup was running.");
        }
        await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor,
            "Package repository cleanup completed",
            $"Preview {previewId}; files deleted {deleted}; preserved {preserved}; already absent {absent}.",
            now, cancellationToken, $"cleanup-preview:{previewId}");
        await transaction.CommitAsync(cancellationToken);
        return new PackageRepositoryCleanupResult(previewId, deleted, preserved, absent);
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
                SELECT EXISTS (
                    SELECT 1 FROM package_repository_operations
                    WHERE state = 'Active' AND expires_utc > $now
                      AND (staging_relative_path = $path OR artifact_sha256 = $sha)
                );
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
