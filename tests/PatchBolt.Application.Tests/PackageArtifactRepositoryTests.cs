using System.Security.Cryptography;
using System.Diagnostics;
using Microsoft.Data.Sqlite;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class PackageArtifactRepositoryTests
{
    [Fact]
    public void Repository_rejects_a_reparse_point_in_the_storage_path()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var root = NewRoot();
        var target = Path.Combine(root, "real-packages");
        var junction = Path.Combine(root, "linked-packages");
        Directory.CreateDirectory(target);
        try
        {
            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/c mklink /J \"{junction}\" \"{target}\"",
                UseShellExecute = false,
                CreateNoWindow = true
            });
            Assert.NotNull(process);
            process!.WaitForExit();
            Assert.Equal(0, process.ExitCode);

            Assert.Throws<IOException>(() =>
                new SqlitePackageArtifactRepository(Path.Combine(root, "patchbolt.db"), junction));
        }
        finally
        {
            try { if (Directory.Exists(junction)) Directory.Delete(junction); } catch (IOException) { }
            Cleanup(root, Path.Combine(root, "patchbolt.db"));
        }
    }

    [Fact]
    public async Task Store_verifies_sha256_and_deduplicates_content_addressed_package()
    {
        var root = NewRoot();
        var database = Path.Combine(root, "patchbolt.db");
        var repositoryRoot = Path.Combine(root, "packages");
        try
        {
            var repository = new SqlitePackageArtifactRepository(database, repositoryRoot);
            var bytes = System.Text.Encoding.UTF8.GetBytes("sample signed package bytes");
            var hash = Convert.ToHexString(SHA256.HashData(bytes));

            var first = await repository.StoreAsync(new MemoryStream(bytes), "update.msu",
                hash, @"DOMAIN\operator", CancellationToken.None);
            var second = await repository.StoreAsync(new MemoryStream(bytes), "renamed.msu",
                hash, @"DOMAIN\admin", CancellationToken.None);

            Assert.Equal(first.Id, second.Id);
            Assert.Equal(hash, first.Sha256);
            Assert.Equal(bytes.Length, first.SizeBytes);
            Assert.Equal(".msu", first.PackageExtension);
            Assert.Equal("Pending", first.SignatureStatus);
            Assert.True(File.Exists(Path.Combine(repositoryRoot, first.StoredRelativePath.Replace('/', Path.DirectorySeparatorChar))));
            Assert.Equal(first, await repository.GetAsync(first.Id, CancellationToken.None));
            Assert.Single(await repository.GetRecentAsync(100, CancellationToken.None));

            var audit = await new SqliteAuditReadRepository(database)
                .GetRecentAsync(10, @"DOMAIN\operator", "Package artifact stored", CancellationToken.None);
            Assert.Single(audit);
            Assert.Contains(hash, audit[0].Outcome);

            var deduplicated = await new SqliteAuditReadRepository(database)
                .GetRecentAsync(10, @"DOMAIN\admin", "Package artifact deduplicated", CancellationToken.None);
            Assert.Single(deduplicated);
            Assert.Contains("existing content reused True", deduplicated[0].Outcome);
        }
        finally { Cleanup(root, database); }
    }



    [Fact]
    public async Task Package_metadata_rolls_back_when_audit_insert_fails_and_file_remains_reconcilable()
    {
        var root = NewRoot();
        var database = Path.Combine(root, "patchbolt.db");
        var repositoryRoot = Path.Combine(root, "packages");
        try
        {
            var repository = new SqlitePackageArtifactRepository(database, repositoryRoot);
            await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadWrite, Cache = SqliteCacheMode.Shared
            }.ToString()))
            {
                await connection.OpenAsync();
                await using var dropAudit = connection.CreateCommand();
                dropAudit.CommandText = "DROP TABLE audit_events;";
                await dropAudit.ExecuteNonQueryAsync();
            }

            var bytes = System.Text.Encoding.UTF8.GetBytes("orphan recovery fixture");
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            await Assert.ThrowsAsync<SqliteException>(() => repository.StoreAsync(
                new MemoryStream(bytes), "orphan.msu", hash, @"DOMAIN\operator", CancellationToken.None));

            Assert.Empty(await repository.GetRecentAsync(100, CancellationToken.None));
            Assert.True(File.Exists(Path.Combine(repositoryRoot, "sha256", hash[..2], hash)));
        }
        finally { Cleanup(root, database); }
    }

    [Fact]
    public async Task Verify_integrity_recomputes_stored_hash_and_detects_tampering()
    {
        var root = NewRoot();
        var database = Path.Combine(root, "patchbolt.db");
        var repositoryRoot = Path.Combine(root, "packages");
        try
        {
            var repository = new SqlitePackageArtifactRepository(database, repositoryRoot);
            var bytes = System.Text.Encoding.UTF8.GetBytes("verified package bytes");
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            var artifact = await repository.StoreAsync(new MemoryStream(bytes), "update.msu",
                hash, @"DOMAIN\operator", CancellationToken.None);

            var intact = await repository.VerifyIntegrityAsync(artifact.Id, CancellationToken.None);
            Assert.NotNull(intact);
            Assert.True(intact.IsIntact);
            Assert.Equal(hash, intact.ActualSha256);

            var storedPath = Path.Combine(repositoryRoot,
                artifact.StoredRelativePath.Replace('/', Path.DirectorySeparatorChar));
            await File.WriteAllTextAsync(storedPath, "tampered package bytes");

            var tampered = await repository.VerifyIntegrityAsync(artifact.Id, CancellationToken.None);
            Assert.NotNull(tampered);
            Assert.False(tampered.IsIntact);
            Assert.NotEqual(artifact.Sha256, tampered.ActualSha256);
        }
        finally { Cleanup(root, database); }
    }

    [Fact]
    public async Task Verify_integrity_fails_closed_when_package_directory_is_replaced_by_a_junction()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var root = NewRoot();
        var database = Path.Combine(root, "patchbolt.db");
        var repositoryRoot = Path.Combine(root, "packages");
        var outside = Path.Combine(root, "outside");
        Directory.CreateDirectory(outside);
        try
        {
            var repository = new SqlitePackageArtifactRepository(database, repositoryRoot);
            var bytes = System.Text.Encoding.UTF8.GetBytes("junction redirected package bytes");
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            var artifact = await repository.StoreAsync(new MemoryStream(bytes), "update.msu",
                hash, @"DOMAIN\operator", CancellationToken.None);

            var packageDirectory = Path.Combine(repositoryRoot, "sha256", hash[..2]);
            File.Delete(Path.Combine(packageDirectory, hash));
            Directory.Delete(packageDirectory);

            using var process = Process.Start(new ProcessStartInfo
            {
                FileName = "cmd.exe",
                Arguments = $"/c mklink /J \"{packageDirectory}\" \"{outside}\"",
                UseShellExecute = false,
                CreateNoWindow = true
            });
            Assert.NotNull(process);
            process!.WaitForExit();
            Assert.Equal(0, process.ExitCode);

            var result = await repository.VerifyIntegrityAsync(artifact.Id, CancellationToken.None);
            Assert.NotNull(result);
            Assert.False(result.IsIntact);
            Assert.Null(result.ActualSha256);
        }
        finally
        {
            try
            {
                var packageDirectory = Path.Combine(repositoryRoot, "sha256");
                if (Directory.Exists(packageDirectory))
                    foreach (var directory in Directory.GetDirectories(packageDirectory))
                        if ((File.GetAttributes(directory) & FileAttributes.ReparsePoint) != 0)
                            Directory.Delete(directory);
            }
            catch (IOException) { }
            Cleanup(root, database);
        }
    }

    [Fact]
    public async Task Verify_integrity_fails_closed_when_content_file_is_missing()
    {
        var root = NewRoot();
        var database = Path.Combine(root, "patchbolt.db");
        var repositoryRoot = Path.Combine(root, "packages");
        try
        {
            var repository = new SqlitePackageArtifactRepository(database, repositoryRoot);
            var bytes = System.Text.Encoding.UTF8.GetBytes("package bytes");
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            var artifact = await repository.StoreAsync(new MemoryStream(bytes), "update.cab",
                hash, @"DOMAIN\operator", CancellationToken.None);
            File.Delete(Path.Combine(repositoryRoot,
                artifact.StoredRelativePath.Replace('/', Path.DirectorySeparatorChar)));

            var result = await repository.VerifyIntegrityAsync(artifact.Id, CancellationToken.None);
            Assert.NotNull(result);
            Assert.False(result.IsIntact);
            Assert.Null(result.ActualSha256);
        }
        finally { Cleanup(root, database); }
    }

    [Fact]
    public async Task Concurrent_duplicate_uploads_share_one_verified_content_address()
    {
        var root = NewRoot();
        var database = Path.Combine(root, "patchbolt.db");
        var repositoryRoot = Path.Combine(root, "packages");
        try
        {
            var repository = new SqlitePackageArtifactRepository(database, repositoryRoot);
            var bytes = new byte[2 * 1024 * 1024];
            RandomNumberGenerator.Fill(bytes);
            var hash = Convert.ToHexString(SHA256.HashData(bytes));

            var results = await Task.WhenAll(
                repository.StoreAsync(new MemoryStream(bytes), "first.msu", hash, @"DOMAIN\alice", CancellationToken.None),
                repository.StoreAsync(new MemoryStream(bytes), "second.msu", hash, @"DOMAIN\bob", CancellationToken.None));

            Assert.Equal(results[0].Id, results[1].Id);
            Assert.Equal(hash, results[0].Sha256);
            Assert.Single(Directory.GetFiles(Path.Combine(repositoryRoot, "sha256", hash[..2])));
            Assert.Single(await repository.GetRecentAsync(100, CancellationToken.None));
            Assert.Empty(Directory.GetFiles(Path.Combine(repositoryRoot, ".staging")));
        }
        finally { Cleanup(root, database); }
    }

    [Fact]
    public async Task Interrupted_upload_removes_partial_staging_file_and_persists_no_metadata()
    {
        var root = NewRoot();
        var database = Path.Combine(root, "patchbolt.db");
        var repositoryRoot = Path.Combine(root, "packages");
        try
        {
            var repository = new SqlitePackageArtifactRepository(database, repositoryRoot);
            var bytes = new byte[2 * 1024 * 1024];
            RandomNumberGenerator.Fill(bytes);
            var hash = Convert.ToHexString(SHA256.HashData(bytes));

            await Assert.ThrowsAsync<IOException>(() => repository.StoreAsync(
                new FailingReadStream(bytes), "interrupted.msu", hash,
                @"DOMAIN\\operator", CancellationToken.None));

            Assert.Empty(await repository.GetRecentAsync(100, CancellationToken.None));
            Assert.Empty(Directory.GetFiles(Path.Combine(repositoryRoot, ".staging")));
            var contentDirectory = Path.Combine(repositoryRoot, "sha256");
            Assert.False(Directory.Exists(contentDirectory) &&
                Directory.GetFiles(contentDirectory, "*", SearchOption.AllDirectories).Length > 0);
        }
        finally { Cleanup(root, database); }
    }

    [Fact]
    public async Task Cancelled_upload_removes_partial_staging_file_and_persists_no_metadata()
    {
        var root = NewRoot();
        var database = Path.Combine(root, "patchbolt.db");
        var repositoryRoot = Path.Combine(root, "packages");
        using var cancellation = new CancellationTokenSource();
        try
        {
            var repository = new SqlitePackageArtifactRepository(database, repositoryRoot);
            var bytes = new byte[2 * 1024 * 1024];
            RandomNumberGenerator.Fill(bytes);
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            var stream = new CancellationBlockingReadStream(bytes);

            var upload = repository.StoreAsync(stream, "cancelled.msu", hash,
                @"DOMAIN\\operator", cancellation.Token);
            await stream.SecondReadStarted.WaitAsync(TimeSpan.FromSeconds(10));
            cancellation.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => upload);
            Assert.Empty(await repository.GetRecentAsync(100, CancellationToken.None));
            Assert.Empty(Directory.GetFiles(Path.Combine(repositoryRoot, ".staging")));
            var contentDirectory = Path.Combine(repositoryRoot, "sha256");
            Assert.False(Directory.Exists(contentDirectory) &&
                Directory.GetFiles(contentDirectory, "*", SearchOption.AllDirectories).Length > 0);
        }
        finally { Cleanup(root, database); }
    }

    [Fact]
    public async Task Store_rejects_hash_mismatch_without_persisting_metadata()
    {
        var root = NewRoot();
        var database = Path.Combine(root, "patchbolt.db");
        try
        {
            var repository = new SqlitePackageArtifactRepository(database, Path.Combine(root, "packages"));
            var bytes = System.Text.Encoding.UTF8.GetBytes("tampered bytes");
            var wrongHash = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes("expected bytes")));

            await Assert.ThrowsAsync<InvalidDataException>(() => repository.StoreAsync(
                new MemoryStream(bytes), "update.cab", wrongHash, @"DOMAIN\operator", CancellationToken.None));
            Assert.Empty(await repository.GetRecentAsync(100, CancellationToken.None));
            Assert.Empty(Directory.GetFiles(Path.Combine(root, "packages", ".staging")));
        }
        finally { Cleanup(root, database); }
    }

    [Theory]
    [InlineData("../outside.msu")]
    [InlineData("..\\outside.msu")]
    [InlineData("script.ps1")]
    [InlineData("payload.zip")]
    [InlineData("")]
    public void Package_filename_rules_reject_paths_and_unsupported_types(string fileName) =>
        Assert.False(PackageArtifactRules.IsSupportedFileName(fileName));

    [Theory]
    [InlineData(".msu")]
    [InlineData(".cab")]
    [InlineData(".msi")]
    [InlineData(".msp")]
    [InlineData(".exe")]
    public void Package_filename_rules_allow_supported_installer_types(string extension) =>
        Assert.True(PackageArtifactRules.IsSupportedFileName("update" + extension));


    [Fact]
    public async Task Database_rejects_verified_package_without_complete_trust_and_publisher_evidence()
    {
        var root = NewRoot();
        var database = Path.Combine(root, "patchbolt.db");
        var repositoryRoot = Path.Combine(root, "packages");
        try
        {
            var repository = new SqlitePackageArtifactRepository(database, repositoryRoot);
            var bytes = System.Text.Encoding.UTF8.GetBytes("pending package must not be promoted");
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            var artifact = await repository.StoreAsync(new MemoryStream(bytes), "update.msi",
                hash, @"DOMAIN\operator", CancellationToken.None);

            await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadWrite, Cache = SqliteCacheMode.Shared
            }.ToString());
            await connection.OpenAsync();

            await using var promoteWithoutEvidence = connection.CreateCommand();
            promoteWithoutEvidence.CommandText = """
                UPDATE package_artifacts SET signature_status = 'Verified' WHERE id = $id;
                """;
            promoteWithoutEvidence.Parameters.AddWithValue("$id", artifact.Id);

            await Assert.ThrowsAsync<SqliteException>(() => promoteWithoutEvidence.ExecuteNonQueryAsync());

            await using var insertAlreadyVerified = connection.CreateCommand();
            insertAlreadyVerified.CommandText = """
                INSERT INTO package_artifacts
                    (id, file_name, sha256, size_bytes, package_extension, stored_relative_path,
                     imported_by, imported_utc, signature_status)
                VALUES
                    ('direct-verified-insert', 'direct.msi', $hash, 1, '.msi', 'sha256/00/example',
                     'test', $imported, 'Verified');
                """;
            insertAlreadyVerified.Parameters.AddWithValue("$hash", new string('B', 64));
            insertAlreadyVerified.Parameters.AddWithValue("$imported", DateTimeOffset.UtcNow.ToString("O"));
            await Assert.ThrowsAsync<SqliteException>(() => insertAlreadyVerified.ExecuteNonQueryAsync());

            await using var promoteWithoutSigner = connection.CreateCommand();
            promoteWithoutSigner.CommandText = """
                UPDATE package_artifacts
                SET signature_status = 'Verified',
                    os_trust_valid = 1,
                    artifact_bytes_unchanged = 1,
                    publisher_policy_accepted = 1,
                    signature_checked_utc = $checked
                WHERE id = $id;
                """;
            promoteWithoutSigner.Parameters.AddWithValue("$checked", DateTimeOffset.UtcNow.ToString("O"));
            promoteWithoutSigner.Parameters.AddWithValue("$id", artifact.Id);

            await Assert.ThrowsAsync<SqliteException>(() => promoteWithoutSigner.ExecuteNonQueryAsync());

            var unchanged = await repository.GetAsync(artifact.Id, CancellationToken.None);
            Assert.NotNull(unchanged);
            Assert.Equal("Pending", unchanged.SignatureStatus);
        }
        finally { Cleanup(root, database); }
    }

    [Fact]
    public async Task Verified_package_artifact_cannot_be_updated_or_deleted()
    {
        var root = NewRoot();
        var database = Path.Combine(root, "patchbolt.db");
        try
        {
            var repository = new SqlitePackageArtifactRepository(database, Path.Combine(root, "packages"));
            var bytes = System.Text.Encoding.UTF8.GetBytes("immutable verified package fixture");
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            var artifact = await repository.StoreAsync(new MemoryStream(bytes), "update.msi",
                hash, @"DOMAIN\operator", CancellationToken.None);

            await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadWrite, Cache = SqliteCacheMode.Shared
            }.ToString());
            await connection.OpenAsync();

            await using (var promote = connection.CreateCommand())
            {
                promote.CommandText = """
                    UPDATE package_artifacts
                    SET signature_status = 'Verified', os_trust_valid = 1,
                        artifact_bytes_unchanged = 1, publisher_policy_accepted = 1,
                        signature_checked_utc = $checked, signer_thumbprint = $thumbprint
                    WHERE id = $id;
                    """;
                promote.Parameters.AddWithValue("$checked", DateTimeOffset.UtcNow.ToString("O"));
                promote.Parameters.AddWithValue("$thumbprint", new string('A', 40));
                promote.Parameters.AddWithValue("$id", artifact.Id);
                Assert.Equal(1, await promote.ExecuteNonQueryAsync());
            }

            await using (var mutate = connection.CreateCommand())
            {
                mutate.CommandText = "UPDATE package_artifacts SET file_name = 'replaced.msi' WHERE id = $id;";
                mutate.Parameters.AddWithValue("$id", artifact.Id);
                await Assert.ThrowsAsync<SqliteException>(() => mutate.ExecuteNonQueryAsync());
            }

            await using (var delete = connection.CreateCommand())
            {
                delete.CommandText = "DELETE FROM package_artifacts WHERE id = $id;";
                delete.Parameters.AddWithValue("$id", artifact.Id);
                await Assert.ThrowsAsync<SqliteException>(() => delete.ExecuteNonQueryAsync());
            }

            var unchanged = await repository.GetAsync(artifact.Id, CancellationToken.None);
            Assert.NotNull(unchanged);
            Assert.Equal("update.msi", unchanged.FileName);
            Assert.Equal(hash, unchanged.Sha256);
            Assert.Equal("Verified", unchanged.SignatureStatus);
        }
        finally { Cleanup(root, database); }
    }

    private sealed class CancellationBlockingReadStream(byte[] bytes) : Stream
    {
        private bool _returnedBytes;
        private readonly TaskCompletionSource<bool> _secondReadStarted =
            new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task SecondReadStarted => _secondReadStarted.Task;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => bytes.Length;
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override async ValueTask<int> ReadAsync(
            Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_returnedBytes)
            {
                _secondReadStarted.TrySetResult(true);
                await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
                return 0;
            }

            var count = Math.Min(buffer.Length, bytes.Length);
            bytes.AsMemory(0, count).CopyTo(buffer);
            _returnedBytes = true;
            return count;
        }

        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private sealed class FailingReadStream(byte[] bytes) : Stream
    {
        private bool _returnedBytes;
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => bytes.Length;
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (_returnedBytes)
                throw new IOException("Simulated interrupted upload stream.");
            var count = Math.Min(buffer.Length, bytes.Length);
            bytes.AsMemory(0, count).CopyTo(buffer);
            _returnedBytes = true;
            return ValueTask.FromResult(count);
        }
        public override void Flush() => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }

    private static string NewRoot()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-package-{Guid.NewGuid():N}");
        Directory.CreateDirectory(path);
        return path;
    }

    private static void Cleanup(string root, string database)
    {
        using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = database, Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared, DefaultTimeout = 10
        }.ToString()))
            SqliteConnection.ClearPool(connection);
        try { if (Directory.Exists(root)) Directory.Delete(root, recursive: true); }
        catch (IOException) { }
        catch (UnauthorizedAccessException) { }
    }
}
