using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class PackageRepositoryReconciliationTests
{
    [Fact]
    public async Task Reconciliation_reports_orphaned_content_missing_content_tampering_and_staging_without_mutating_files()
    {
        var root = Path.Combine(Path.GetTempPath(), $"patchbolt-reconcile-{Guid.NewGuid():N}");
        var database = Path.Combine(root, "patchbolt.db");
        var packages = Path.Combine(root, "packages");
        Directory.CreateDirectory(root);
        try
        {
            var repository = new SqlitePackageArtifactRepository(database, packages);
            var intactBytes = System.Text.Encoding.UTF8.GetBytes("intact package");
            var tamperedBytes = System.Text.Encoding.UTF8.GetBytes("before tampering");
            var missingBytes = System.Text.Encoding.UTF8.GetBytes("missing package");
            var intact = await Store(repository, intactBytes, "intact.msu");
            var tampered = await Store(repository, tamperedBytes, "tampered.cab");
            var missing = await Store(repository, missingBytes, "missing.msu");

            var tamperedPath = Path.Combine(packages, tampered.StoredRelativePath.Replace('/', Path.DirectorySeparatorChar));
            await File.WriteAllTextAsync(tamperedPath, "changed bytes");
            File.Delete(Path.Combine(packages, missing.StoredRelativePath.Replace('/', Path.DirectorySeparatorChar)));

            var orphanBytes = System.Text.Encoding.UTF8.GetBytes("orphan bytes");
            var orphanHash = Convert.ToHexString(SHA256.HashData(orphanBytes));
            var orphanPath = Path.Combine(packages, "sha256", orphanHash[..2], orphanHash);
            Directory.CreateDirectory(Path.GetDirectoryName(orphanPath)!);
            await File.WriteAllBytesAsync(orphanPath, orphanBytes);

            var staging = Path.Combine(packages, ".staging");
            Directory.CreateDirectory(staging);
            var stagingPath = Path.Combine(staging, "interrupted.part");
            await File.WriteAllTextAsync(stagingPath, "partial upload");
            var before = Directory.GetFiles(packages, "*", SearchOption.AllDirectories)
                .OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray();

            var report = await new SqlitePackageRepositoryReconciler(database, packages)
                .ReconcileAsync(CancellationToken.None);

            Assert.Contains(report.Findings, x => x.Kind == "IntegrityMismatch" && x.ArtifactId == tampered.Id);
            Assert.Contains(report.Findings, x => x.Kind == "MissingContent" && x.ArtifactId == missing.Id);
            Assert.Contains(report.Findings, x => x.Kind == "OrphanedContent" && x.RelativePath.EndsWith(orphanHash));
            Assert.Contains(report.Findings, x => x.Kind is "RecentStagingFile" or "StagingOlderThan24Hours");
            var after = Directory.GetFiles(packages, "*", SearchOption.AllDirectories)
                .OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToArray();
            Assert.Equal(before, after);
            Assert.True(File.Exists(Path.Combine(packages, intact.StoredRelativePath.Replace('/', Path.DirectorySeparatorChar))));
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

    private static Task<PackageArtifact> Store(IPackageArtifactRepository repository, byte[] bytes, string name) =>
        repository.StoreAsync(new MemoryStream(bytes), name,
            Convert.ToHexString(SHA256.HashData(bytes)), @"DOMAIN\operator", CancellationToken.None);
}
