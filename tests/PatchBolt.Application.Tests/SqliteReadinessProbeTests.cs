using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class SqliteReadinessProbeTests
{
    [Fact]
    public async Task Readiness_requires_database_and_package_directory()
    {
        var root = Path.Combine(Path.GetTempPath(), $"patchbolt-ready-{Guid.NewGuid():N}");
        var database = Path.Combine(root, "data.db");
        var packages = Path.Combine(root, "packages");
        Directory.CreateDirectory(packages);
        try
        {
            // A read-write connection can open an empty SQLite file; readiness is
            // about dependency reachability, not application schema completeness.
            await using (var connection = new Microsoft.Data.Sqlite.SqliteConnection(
                new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = database }.ToString()))
            {
                await connection.OpenAsync();
            }

            SqliteSchemaInitializer.Initialize(database);
            var probe = new SqliteReadinessProbe(database, packages, PackageSignerEvidenceTestSupport.CreateProtector());
            Assert.True(await probe.IsReadyAsync(CancellationToken.None));
            Assert.Empty(Directory.GetFiles(packages, ".patchbolt-readiness-*"));

            var missingStorage = new SqliteReadinessProbe(database, Path.Combine(root, "missing"), PackageSignerEvidenceTestSupport.CreateProtector());
            Assert.False(await missingStorage.IsReadyAsync(CancellationToken.None));
        }
        finally
        {
            ClearPool(database);
            try { Directory.Delete(root, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task Readiness_fails_closed_without_external_signer_evidence_hmac_key()
    {
        var root = Path.Combine(Path.GetTempPath(), $"patchbolt-ready-{Guid.NewGuid():N}");
        var database = Path.Combine(root, "data.db");
        var packages = Path.Combine(root, "packages");
        Directory.CreateDirectory(packages);
        try
        {
            SqliteSchemaInitializer.Initialize(database);
            var probe = new SqliteReadinessProbe(database, packages);
            Assert.False(await probe.IsReadyAsync(CancellationToken.None));
        }
        finally
        {
            ClearPool(database);
            try { Directory.Delete(root, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task Readiness_fails_closed_when_database_is_missing()
    {
        var root = Path.Combine(Path.GetTempPath(), $"patchbolt-ready-{Guid.NewGuid():N}");
        var packages = Path.Combine(root, "packages");
        Directory.CreateDirectory(packages);
        try
        {
            var probe = new SqliteReadinessProbe(Path.Combine(root, "missing.db"), packages, PackageSignerEvidenceTestSupport.CreateProtector());
            Assert.False(await probe.IsReadyAsync(CancellationToken.None));
        }
        finally
        {
            try { Directory.Delete(root, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Theory]
    [InlineData("manual_job_targets")]
    [InlineData("endpoint_identity_baselines")]
    [InlineData("endpoint_scan_results")]
    [InlineData("publisher_allowlist")]
    [InlineData("package_signer_evidence")]
    [InlineData("package_repository_operations")]
    [InlineData("package_repository_cleanup_previews")]
    [InlineData("deployment_requests")]
    [InlineData("deployment_request_reviews")]
    [InlineData("lifecycle_sync_runs")]
    [InlineData("lifecycle_catalog_snapshots")]
    [InlineData("lifecycle_catalog_records")]
    [InlineData("lifecycle_catalog_state")]
    public async Task Readiness_fails_closed_when_a_required_operational_table_is_missing(string table)
    {
        var root = Path.Combine(Path.GetTempPath(), $"patchbolt-ready-{Guid.NewGuid():N}");
        var database = Path.Combine(root, "data.db");
        var packages = Path.Combine(root, "packages");
        Directory.CreateDirectory(packages);
        try
        {
            SqliteSchemaInitializer.Initialize(database);
            await using (var connection = new Microsoft.Data.Sqlite.SqliteConnection(
                new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = database }.ToString()))
            {
                await connection.OpenAsync();
                await using var command = connection.CreateCommand();
                command.CommandText = $"DROP TABLE \"{table}\";";
                await command.ExecuteNonQueryAsync();
            }

            var probe = new SqliteReadinessProbe(database, packages, PackageSignerEvidenceTestSupport.CreateProtector());
            Assert.False(await probe.IsReadyAsync(CancellationToken.None));
        }
        finally
        {
            ClearPool(database);
            try { Directory.Delete(root, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task Readiness_fails_closed_when_schema_migrations_are_outdated()
    {
        var root = Path.Combine(Path.GetTempPath(), $"patchbolt-ready-{Guid.NewGuid():N}");
        var database = Path.Combine(root, "data.db");
        var packages = Path.Combine(root, "packages");
        Directory.CreateDirectory(packages);
        try
        {
            SqliteSchemaInitializer.Initialize(database);
            await using (var connection = new Microsoft.Data.Sqlite.SqliteConnection(
                new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = database }.ToString()))
            {
                await connection.OpenAsync();
                await using var command = connection.CreateCommand();
                command.CommandText = "DELETE FROM schema_migrations WHERE version = 27;";
                await command.ExecuteNonQueryAsync();
            }

            var probe = new SqliteReadinessProbe(database, packages, PackageSignerEvidenceTestSupport.CreateProtector());
            Assert.False(await probe.IsReadyAsync(CancellationToken.None));
        }
        finally
        {
            ClearPool(database);
            try { Directory.Delete(root, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }


    [Fact]
    public async Task Readiness_fails_closed_when_signer_chain_schema_is_missing()
    {
        var root = Path.Combine(Path.GetTempPath(), $"patchbolt-ready-{Guid.NewGuid():N}");
        var database = Path.Combine(root, "data.db");
        var packages = Path.Combine(root, "packages");
        Directory.CreateDirectory(packages);
        try
        {
            SqliteSchemaInitializer.Initialize(database);
            await using (var connection = new Microsoft.Data.Sqlite.SqliteConnection(
                new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = database }.ToString()))
            {
                await connection.OpenAsync();
                await using var command = connection.CreateCommand();
                command.CommandText = "ALTER TABLE package_signer_evidence DROP COLUMN signer_certificate_chain_json;";
                await command.ExecuteNonQueryAsync();
            }

            var probe = new SqliteReadinessProbe(database, packages, PackageSignerEvidenceTestSupport.CreateProtector());
            Assert.False(await probe.IsReadyAsync(CancellationToken.None));
        }
        finally
        {
            ClearPool(database);
            try { Directory.Delete(root, recursive: true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    private static void ClearPool(string databasePath)
    {
        if (!File.Exists(databasePath)) return;
        using var connection = new Microsoft.Data.Sqlite.SqliteConnection(
            new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = databasePath }.ToString());
        Microsoft.Data.Sqlite.SqliteConnection.ClearPool(connection);
    }
}