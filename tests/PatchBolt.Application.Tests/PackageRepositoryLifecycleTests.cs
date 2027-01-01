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

            var result = await secondInstance.ExecuteCleanupAsync(preview.Id, @"DOMAIN\admin", CancellationToken.None);

            Assert.Equal(1, result.DeletedCount);
            Assert.Equal(1, result.PreservedCount);
            Assert.False(File.Exists(orphanPath));
            Assert.True(File.Exists(stagingPath));
            Assert.True(File.Exists(Path.Combine(packages, artifact.StoredRelativePath.Replace('/', Path.DirectorySeparatorChar))));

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
}
