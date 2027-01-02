using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class PackageRepositoryLifecycleTests
{
    [Fact]
    public async Task Cleanup_rechecks_references_and_preserves_files_with_live_cross_instance_leases()
    {
        var root = Path.Combine(Path.GetTempPath(), $"patchbolt-lifecycle-{Guid.NewGuid():N}");
        var database = Path.Combine(root, "patchbolt.db");
        var packages = Path.Combine(root, "packages");
        Directory.CreateDirectory(root);
        try
        {
            var repository = new SqlitePackageArtifactRepository(database, packages);
            var bytes = System.Text.Encoding.UTF8.GetBytes("referenced package");
            var artifact = await repository.StoreAsync(new MemoryStream(bytes), "referenced.msu",
                Convert.ToHexString(SHA256.HashData(bytes)), @"DOMAIN\operator", CancellationToken.None);

            var orphanBytes = System.Text.Encoding.UTF8.GetBytes("unreferenced package");
            var orphanHash = Convert.ToHexString(SHA256.HashData(orphanBytes));
            var orphanPath = Path.Combine(packages, "sha256", orphanHash[..2], orphanHash);
            Directory.CreateDirectory(Path.GetDirectoryName(orphanPath)!);
            await File.WriteAllBytesAsync(orphanPath, orphanBytes);
            File.SetLastWriteTimeUtc(orphanPath, DateTime.UtcNow.AddDays(-2));

            var lateReferenceBytes = System.Text.Encoding.UTF8.GetBytes("late metadata reference");
            var lateReferenceHash = Convert.ToHexString(SHA256.HashData(lateReferenceBytes));
            var lateReferencePath = Path.Combine(packages, "sha256", lateReferenceHash[..2], lateReferenceHash);
            Directory.CreateDirectory(Path.GetDirectoryName(lateReferencePath)!);
            await File.WriteAllBytesAsync(lateReferencePath, lateReferenceBytes);
            File.SetLastWriteTimeUtc(lateReferencePath, DateTime.UtcNow.AddDays(-2));

            var stagingName = Guid.NewGuid().ToString("N") + ".part";
            var stagingRelative = ".staging/" + stagingName;
            var stagingPath = Path.Combine(packages, ".staging", stagingName);
            Directory.CreateDirectory(Path.GetDirectoryName(stagingPath)!);
            await File.WriteAllTextAsync(stagingPath, "in-flight upload");
            File.SetLastWriteTimeUtc(stagingPath, DateTime.UtcNow.AddDays(-2));

            var firstInstance = new SqlitePackageRepositoryLifecycleService(database, packages);
            var secondInstance = new SqlitePackageRepositoryLifecycleService(database, packages);
            var lease = await firstInstance.BeginOperationAsync("Upload", null,
                stagingRelative, CancellationToken.None);

            var preview = await secondInstance.CreateCleanupPreviewAsync(@"DOMAIN\admin", CancellationToken.None);
            Assert.Contains(preview.Candidates, x => x.RelativePath == orphanPath.Substring(packages.Length + 1).Replace('\\', '/'));
            Assert.Contains(preview.Candidates, x => x.RelativePath == stagingRelative);
            Assert.Contains(preview.Candidates, x => x.RelativePath == Path.GetRelativePath(packages, lateReferencePath).Replace('\\', '/'));

            await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared
            }.ToString()))
            {
                await connection.OpenAsync();
                await using var insert = connection.CreateCommand();
                insert.CommandText = """
                    INSERT INTO package_artifacts
                        (id, file_name, sha256, size_bytes, package_extension, stored_relative_path,
                         imported_by, imported_utc, signature_status)
                    VALUES ($id, 'late-reference.cab', $sha, $size, '.cab', $path,
                            'DOMAIN\operator', $now, 'Pending');
                    """;
                insert.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("N"));
                insert.Parameters.AddWithValue("$sha", lateReferenceHash);
                insert.Parameters.AddWithValue("$size", lateReferenceBytes.Length);
                insert.Parameters.AddWithValue("$path", Path.GetRelativePath(packages, lateReferencePath).Replace('\\', '/'));
                insert.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToString("O"));
                await insert.ExecuteNonQueryAsync();
            }

            var result = await secondInstance.ExecuteCleanupAsync(preview.Id, @"DOMAIN\admin", CancellationToken.None);

            Assert.Equal(1, result.DeletedCount);
            Assert.Equal(2, result.PreservedCount);
            Assert.False(File.Exists(orphanPath));
            Assert.True(File.Exists(stagingPath));
            Assert.True(File.Exists(lateReferencePath));
            Assert.True(File.Exists(Path.Combine(packages, artifact.StoredRelativePath.Replace('/', Path.DirectorySeparatorChar))));
            {
await using (var auditConnection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadOnly, Cache = SqliteCacheMode.Shared
            }.ToString()))
            {
                await auditConnection.OpenAsync();
                await using var auditQuery = auditConnection.CreateCommand();
                auditQuery.CommandText = "SELECT COUNT(*) FROM audit_events WHERE action = 'Package repository cleanup deletion';";
                Assert.Equal(1L, (long)(await auditQuery.ExecuteScalarAsync())!);
            }
            }

            await firstInstance.CompleteOperationAsync(lease, CancellationToken.None);
        }
        finally
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared
            }.ToString());
            SqliteConnection.ClearPool(connection);
            try { Directory.Delete(root, recursive: true); } catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task Operation_lease_rejects_unowned_staging_paths()
    {
        var root = Path.Combine(Path.GetTempPath(), $"patchbolt-lifecycle-path-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        var database = Path.Combine(root, "patchbolt.db");
        var packages = Path.Combine(root, "packages");
        try
        {
            var lifecycle = new SqlitePackageRepositoryLifecycleService(database, packages);
            await Assert.ThrowsAsync<ArgumentException>(() => lifecycle.BeginOperationAsync(
                "Upload", new string('A', 64), "../outside.part", CancellationToken.None));
        }
        finally
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared
            }.ToString());
            SqliteConnection.ClearPool(connection);
            try { Directory.Delete(root, recursive: true); } catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
    [Fact]
    public async Task Expired_operation_lease_cannot_be_renewed()
    {
        var root = Path.Combine(Path.GetTempPath(), $"patchbolt-lifecycle-expiry-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        var database = Path.Combine(root, "patchbolt.db");
        var packages = Path.Combine(root, "packages");
        try
        {
            var lifecycle = new SqlitePackageRepositoryLifecycleService(database, packages);
            var stagingRelative = ".staging/" + Guid.NewGuid().ToString("N") + ".part";
            var lease = await lifecycle.BeginOperationAsync("Upload", null, stagingRelative, CancellationToken.None);
            await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared
            }.ToString());
            await connection.OpenAsync();
            await using var expire = connection.CreateCommand();
            expire.CommandText = "UPDATE package_repository_operations SET expires_utc = $expired WHERE id = $id;";
            expire.Parameters.AddWithValue("$expired", DateTimeOffset.UtcNow.AddMinutes(-1).ToString("O"));
            expire.Parameters.AddWithValue("$id", lease);
            await expire.ExecuteNonQueryAsync();

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                lifecycle.RenewOperationAsync(lease, CancellationToken.None));
        }
        finally
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared
            }.ToString());
            SqliteConnection.ClearPool(connection);
            try { Directory.Delete(root, recursive: true); } catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }


    [Fact]
    public async Task Cleanup_resumes_a_deleting_journal_item_after_file_was_removed_before_database_completion()
    {
        var root = Path.Combine(Path.GetTempPath(), $"patchbolt-cleanup-recovery-{Guid.NewGuid():N}");
        var database = Path.Combine(root, "patchbolt.db");
        var packages = Path.Combine(root, "packages");
        Directory.CreateDirectory(root);
        try
        {
            var bytes = System.Text.Encoding.UTF8.GetBytes("orphaned package content");
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            var relative = $"sha256/{hash[..2]}/{hash}";
            var full = Path.Combine(packages, relative.Replace('/', Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            await File.WriteAllBytesAsync(full, bytes);
            File.SetLastWriteTimeUtc(full, DateTime.UtcNow.AddDays(-2));

            var lifecycle = new SqlitePackageRepositoryLifecycleService(database, packages);
            var preview = await lifecycle.CreateCleanupPreviewAsync(@"DOMAIN\admin", CancellationToken.None);
            Assert.Contains(preview.Candidates, x => x.RelativePath == relative);

            // Model a process stop after File.Delete succeeded but before the journal
            // state could be advanced from Deleting to Deleted.
            await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared
            }.ToString()))
            {
                await connection.OpenAsync();
                await using var insert = connection.CreateCommand();
                insert.CommandText = """
                    INSERT INTO package_repository_cleanup_items
                        (preview_id, relative_path, kind, state, updated_utc)
                    VALUES ($preview, $path, 'OrphanedContent', 'Deleting', $now);
                    """;
                insert.Parameters.AddWithValue("$preview", preview.Id);
                insert.Parameters.AddWithValue("$path", relative);
                insert.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToString("O"));
                await insert.ExecuteNonQueryAsync();
            }

            File.Delete(full);
            var result = await lifecycle.ExecuteCleanupAsync(preview.Id, @"DOMAIN\admin", CancellationToken.None);

            Assert.Equal(1, result.DeletedCount);
            Assert.Equal(0, result.PreservedCount);
            Assert.Equal(0, result.AlreadyAbsentCount);
            Assert.False(File.Exists(full));
            await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadOnly, Cache = SqliteCacheMode.Shared
            }.ToString()))
            {
                await connection.OpenAsync();
                await using var query = connection.CreateCommand();
                query.CommandText = """
                    SELECT state FROM package_repository_cleanup_items
                    WHERE preview_id = $preview AND relative_path = $path;
                    """;
                query.Parameters.AddWithValue("$preview", preview.Id);
                query.Parameters.AddWithValue("$path", relative);
                Assert.Equal("Deleted", (string?)await query.ExecuteScalarAsync());
            }
        }
        finally
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared
            }.ToString());
            SqliteConnection.ClearPool(connection);
            try { Directory.Delete(root, recursive: true); } catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }


    [Fact]
    public async Task Expired_cleanup_preview_without_prior_delete_intent_cannot_delete_files()
    {
        var root = Path.Combine(Path.GetTempPath(), $"patchbolt-cleanup-expired-{Guid.NewGuid():N}");
        var database = Path.Combine(root, "patchbolt.db");
        var packages = Path.Combine(root, "packages");
        Directory.CreateDirectory(root);
        try
        {
            var bytes = System.Text.Encoding.UTF8.GetBytes("expired preview content");
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            var relative = $"sha256/{hash[..2]}/{hash}";
            var full = Path.Combine(packages, relative.Replace('/', Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            await File.WriteAllBytesAsync(full, bytes);
            File.SetLastWriteTimeUtc(full, DateTime.UtcNow.AddDays(-2));

            var lifecycle = new SqlitePackageRepositoryLifecycleService(database, packages);
            var preview = await lifecycle.CreateCleanupPreviewAsync(@"DOMAIN\admin", CancellationToken.None);
            await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared
            }.ToString()))
            {
                await connection.OpenAsync();
                await using var expire = connection.CreateCommand();
                expire.CommandText = "UPDATE package_repository_cleanup_previews SET expires_utc = $expired WHERE id = $id;";
                expire.Parameters.AddWithValue("$expired", DateTimeOffset.UtcNow.AddMinutes(-1).ToString("O"));
                expire.Parameters.AddWithValue("$id", preview.Id);
                await expire.ExecuteNonQueryAsync();
            }

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                lifecycle.ExecuteCleanupAsync(preview.Id, @"DOMAIN\admin", CancellationToken.None));
            Assert.True(File.Exists(full));
        }
        finally
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared
            }.ToString());
            SqliteConnection.ClearPool(connection);
            try { Directory.Delete(root, recursive: true); } catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task Expired_cleanup_preview_can_resume_only_an_already_journaled_deletion()
    {
        var root = Path.Combine(Path.GetTempPath(), $"patchbolt-cleanup-resume-{Guid.NewGuid():N}");
        var database = Path.Combine(root, "patchbolt.db");
        var packages = Path.Combine(root, "packages");
        Directory.CreateDirectory(root);
        try
        {
            var bytes = System.Text.Encoding.UTF8.GetBytes("interrupted delete content");
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            var relative = $"sha256/{hash[..2]}/{hash}";
            var full = Path.Combine(packages, relative.Replace('/', Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Path.GetDirectoryName(full)!);
            await File.WriteAllBytesAsync(full, bytes);
            File.SetLastWriteTimeUtc(full, DateTime.UtcNow.AddDays(-2));

            var lifecycle = new SqlitePackageRepositoryLifecycleService(database, packages);
            var preview = await lifecycle.CreateCleanupPreviewAsync(@"DOMAIN\admin", CancellationToken.None);
            await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared
            }.ToString()))
            {
                await connection.OpenAsync();
                await using var journal = connection.CreateCommand();
                journal.CommandText = """
                    INSERT INTO package_repository_cleanup_items
                        (preview_id, relative_path, kind, state, updated_utc)
                    VALUES ($preview, $path, 'OrphanedContent', 'Deleting', $now);
                    UPDATE package_repository_cleanup_previews SET expires_utc = $expired WHERE id = $preview;
                    """;
                journal.Parameters.AddWithValue("$preview", preview.Id);
                journal.Parameters.AddWithValue("$path", relative);
                journal.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToString("O"));
                journal.Parameters.AddWithValue("$expired", DateTimeOffset.UtcNow.AddMinutes(-1).ToString("O"));
                await journal.ExecuteNonQueryAsync();
            }

            var result = await lifecycle.ExecuteCleanupAsync(preview.Id, @"DOMAIN\admin", CancellationToken.None);
            Assert.Equal(1, result.DeletedCount);
            Assert.False(File.Exists(full));
        }
        finally
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared
            }.ToString());
            SqliteConnection.ClearPool(connection);
            try { Directory.Delete(root, recursive: true); } catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

}
