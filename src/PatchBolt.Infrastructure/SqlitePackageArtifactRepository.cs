using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

public sealed class SqlitePackageArtifactRepository : IPackageArtifactRepository
{
    private const long MaximumPackageBytes = 8L * 1024 * 1024 * 1024;
    private readonly string _connectionString;
    private readonly string _repositoryRoot;
    private readonly IPackageRepositoryLifecycleService _lifecycle;

    public SqlitePackageArtifactRepository(string databasePath, string repositoryRoot)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(repositoryRoot);
        _repositoryRoot = Path.GetFullPath(repositoryRoot);
        _lifecycle = new SqlitePackageRepositoryLifecycleService(databasePath, _repositoryRoot);
        Directory.CreateDirectory(_repositoryRoot);
        PackageStoragePathGuard.EnsureNoReparsePointInPath(_repositoryRoot);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            DefaultTimeout = 10
        }.ToString();
        SqliteSchemaInitializer.Initialize(databasePath);
    }

    public async Task<PackageArtifact> StoreAsync(
        Stream content, string fileName, string expectedSha256, string importedBy,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(content);
        if (!content.CanRead)
            throw new ArgumentException("Package content stream must be readable.", nameof(content));
        if (!PackageArtifactRules.IsSupportedFileName(fileName))
            throw new ArgumentException("Only MSU, CAB, MSI, MSP and EXE package files are supported.", nameof(fileName));
        if (!PackageArtifactRules.IsValidSha256(expectedSha256))
            throw new ArgumentException("A valid SHA-256 digest is required.", nameof(expectedSha256));
        if (string.IsNullOrWhiteSpace(importedBy) || importedBy.Length > 256)
            throw new ArgumentException("A valid importing identity is required.", nameof(importedBy));

        expectedSha256 = expectedSha256.ToUpperInvariant();
        var stagingDirectory = Path.Combine(_repositoryRoot, ".staging");
        Directory.CreateDirectory(stagingDirectory);
        PackageStoragePathGuard.EnsureNoReparsePointInPath(stagingDirectory);
        var stagingPath = Path.Combine(stagingDirectory, Guid.NewGuid().ToString("N") + ".part");
        var stagingRelativePath = Path.GetRelativePath(_repositoryRoot, stagingPath).Replace('\\', '/');
        var operationId = await _lifecycle.BeginOperationAsync("Upload", expectedSha256, stagingRelativePath, cancellationToken);
        var lastLeaseRenewal = DateTimeOffset.UtcNow;
        long size = 0;
        string actualHash;

        try
        {
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            var buffer = new byte[1024 * 1024];
            await using (var destination = new FileStream(stagingPath, FileMode.CreateNew, FileAccess.Write,
                FileShare.None, buffer.Length, FileOptions.Asynchronous | FileOptions.SequentialScan))
            {
                while (true)
                {
                    var read = await content.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken);
                    if (read == 0) break;
                    size = checked(size + read);
                    if (size > MaximumPackageBytes)
                        throw new InvalidDataException("Package exceeds the 8 GiB repository limit.");
                    hash.AppendData(buffer, 0, read);
                    await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
                    if (DateTimeOffset.UtcNow - lastLeaseRenewal >= TimeSpan.FromMinutes(5))
                    {
                        await _lifecycle.RenewOperationAsync(operationId, cancellationToken);
                        lastLeaseRenewal = DateTimeOffset.UtcNow;
                    }
                }
                await destination.FlushAsync(cancellationToken);
            }

            if (size == 0)
                throw new InvalidDataException("Empty package files are not accepted.");

            actualHash = Convert.ToHexString(hash.GetHashAndReset());
            if (!string.Equals(actualHash, expectedSha256, StringComparison.Ordinal))
                throw new InvalidDataException("SHA-256 mismatch. The package was not added to the repository.");

            var relativePath = Path.Combine("sha256", actualHash[..2], actualHash).Replace('\\', '/');
            var finalPath = Path.Combine(_repositoryRoot, "sha256", actualHash[..2], actualHash);
            var finalDirectory = Path.GetDirectoryName(finalPath)!;
            PackageStoragePathGuard.EnsureNoReparsePointInPath(finalDirectory);
            Directory.CreateDirectory(finalDirectory);
            PackageStoragePathGuard.EnsureNoReparsePointInPath(finalPath);

            if (File.Exists(finalPath))
            {
                var existingHash = await ComputeSha256Async(finalPath, cancellationToken);
                if (!string.Equals(existingHash, actualHash, StringComparison.Ordinal))
                    throw new IOException("Existing content-addressed package failed integrity verification.");
                File.Delete(stagingPath);
            }
            else
            {
                try
                {
                    File.Move(stagingPath, finalPath);
                }
                catch (IOException) when (File.Exists(finalPath))
                {
                    // Another upload may have won the same content-addressed move.
                    // Verify the winner rather than failing a legitimate concurrent deduplication.
                    var concurrentHash = await ComputeSha256Async(finalPath, cancellationToken);
                    if (!string.Equals(concurrentHash, actualHash, StringComparison.Ordinal))
                        throw new IOException("Concurrent content-addressed package failed integrity verification.");
                    File.Delete(stagingPath);
                }
            }

            var now = DateTimeOffset.UtcNow;
            var artifact = new PackageArtifact(Guid.NewGuid().ToString("N"), fileName,
                actualHash, size, Path.GetExtension(fileName).ToLowerInvariant(),
                relativePath, importedBy, now, "Pending");

            await using var connection = new SqliteConnection(_connectionString);
            await connection.OpenAsync(cancellationToken);
            await using var transaction = connection.BeginTransaction(deferred: false);
            var inserted = false;
            await using (var insert = connection.CreateCommand())
            {
                insert.Transaction = transaction;
                insert.CommandText = """
                    INSERT INTO package_artifacts
                        (id, file_name, sha256, size_bytes, package_extension, stored_relative_path,
                         imported_by, imported_utc, signature_status)
                    VALUES
                        ($id, $name, $sha, $size, $extension, $path, $actor, $imported, 'Pending')
                    ON CONFLICT(sha256) DO NOTHING;
                    """;
                insert.Parameters.AddWithValue("$id", artifact.Id);
                insert.Parameters.AddWithValue("$name", artifact.FileName);
                insert.Parameters.AddWithValue("$sha", artifact.Sha256);
                insert.Parameters.AddWithValue("$size", artifact.SizeBytes);
                insert.Parameters.AddWithValue("$extension", artifact.PackageExtension);
                insert.Parameters.AddWithValue("$path", artifact.StoredRelativePath);
                insert.Parameters.AddWithValue("$actor", artifact.ImportedBy);
                insert.Parameters.AddWithValue("$imported", artifact.ImportedUtc.ToString("O"));
                inserted = await insert.ExecuteNonQueryAsync(cancellationToken) == 1;
            }

            await using var select = connection.CreateCommand();
            select.Transaction = transaction;
            select.CommandText = """
                SELECT id, file_name, sha256, size_bytes, package_extension, stored_relative_path,
                       imported_by, imported_utc, signature_status
                FROM package_artifacts WHERE sha256 = $sha;
                """;
            select.Parameters.AddWithValue("$sha", actualHash);
            await using var reader = await select.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
                throw new InvalidOperationException("Package metadata could not be persisted.");
            var saved = ReadArtifact(reader);
            await reader.CloseAsync();
            await SqliteAuditTransactionWriter.InsertAsync(
                connection, transaction, importedBy,
                inserted ? "Package artifact stored" : "Package artifact deduplicated",
                $"SHA-256 {saved.Sha256}; bytes {saved.SizeBytes}; existing content reused {(!inserted)}. Signature status Pending; not approved for deployment.",
                now, cancellationToken, $"package-artifact:{saved.Id}");
            await transaction.CommitAsync(cancellationToken);
            return saved;
        }
        finally
        {
            // Lease completion must run even if staging-file cleanup itself fails.
            // Otherwise a filesystem error unnecessarily leaves the operation active
            // until lease expiry and can delay safe repository reconciliation.
            try
            {
                if (File.Exists(stagingPath))
                    File.Delete(stagingPath);
            }
            finally
            {
                await _lifecycle.CompleteOperationAsync(operationId, CancellationToken.None);
            }
        }
    }

    public async Task<PackageIntegrityResult?> VerifyIntegrityAsync(
        string id, CancellationToken cancellationToken)
    {
        var artifact = await GetAsync(id, cancellationToken);
        if (artifact is null)
            return null;

        var operationId = await _lifecycle.BeginOperationAsync(
            "IntegrityVerification", artifact.Sha256, null, cancellationToken);
        try
        {
        var path = Path.GetFullPath(Path.Combine(_repositoryRoot, artifact.StoredRelativePath));
        try
        {
            PackageStoragePathGuard.EnsureNoReparsePointInPath(path);
        }
        catch (IOException)
        {
            return new PackageIntegrityResult(artifact.Id, artifact.Sha256, null, null, false);
        }
        var relative = Path.GetRelativePath(_repositoryRoot, path);
        if (Path.IsPathRooted(relative) ||
            relative == ".." ||
            relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) ||
            relative.StartsWith(".." + Path.AltDirectorySeparatorChar, StringComparison.Ordinal) ||
            !File.Exists(path))
            return new PackageIntegrityResult(artifact.Id, artifact.Sha256, null, null, false);

        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            1024 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        var buffer = new byte[1024 * 1024];
        var actualSize = 0L;
        var lastLeaseRenewal = DateTimeOffset.UtcNow;
        while (true)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken);
            if (read == 0) break;
            actualSize = checked(actualSize + read);
            hash.AppendData(buffer, 0, read);
            if (DateTimeOffset.UtcNow - lastLeaseRenewal >= TimeSpan.FromMinutes(5))
            {
                await _lifecycle.RenewOperationAsync(operationId, cancellationToken);
                lastLeaseRenewal = DateTimeOffset.UtcNow;
            }
        }
        var actualHash = Convert.ToHexString(hash.GetHashAndReset());
        var intact = actualSize == artifact.SizeBytes &&
            string.Equals(actualHash, artifact.Sha256, StringComparison.Ordinal);
        return new PackageIntegrityResult(artifact.Id, artifact.Sha256, actualHash, actualSize, intact);
        }
        finally
        {
            await _lifecycle.CompleteOperationAsync(operationId, CancellationToken.None);
        }
    }

    public async Task<PackageArtifact?> GetAsync(string id, CancellationToken cancellationToken)
    {
        if (!Guid.TryParseExact(id, "N", out _)) return null;
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, file_name, sha256, size_bytes, package_extension, stored_relative_path,
                   imported_by, imported_utc, signature_status
            FROM package_artifacts WHERE id = $id;
            """;
        command.Parameters.AddWithValue("$id", id);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? ReadArtifact(reader) : null;
    }

    public async Task<IReadOnlyList<PackageArtifact>> GetRecentAsync(
        int take, CancellationToken cancellationToken)
    {
        take = Math.Clamp(take, 1, 100);
        var artifacts = new List<PackageArtifact>();
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, file_name, sha256, size_bytes, package_extension, stored_relative_path,
                   imported_by, imported_utc, signature_status
            FROM package_artifacts ORDER BY imported_utc DESC LIMIT $take;
            """;
        command.Parameters.AddWithValue("$take", take);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
            artifacts.Add(ReadArtifact(reader));
        return artifacts;
    }

    private static PackageArtifact ReadArtifact(SqliteDataReader reader) =>
        new(reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetInt64(3),
            reader.GetString(4), reader.GetString(5), reader.GetString(6),
            DateTimeOffset.Parse(reader.GetString(7), System.Globalization.CultureInfo.InvariantCulture),
            reader.GetString(8));

    private static async Task<string> ComputeSha256Async(string path, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read,
            1024 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
        var hash = await SHA256.HashDataAsync(stream, cancellationToken);
        return Convert.ToHexString(hash);
    }
}
