using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class InventoryImportTests
{
    [Fact]
    public async Task Import_inserts_computer_and_repeat_import_updates_same_identity()
    {
        using var database = new TemporaryDatabase();
        var repository = new SqliteInventoryRepository(database.Path);
        var guid = Guid.NewGuid().ToString("D");
        var computer = new DiscoveredComputer("PC-01", "Windows 11", "CN=PC-01,OU=Workstations,DC=example,DC=test",
            guid, "Workstation", DateTimeOffset.UtcNow);

        var first = await repository.ImportAsync([computer], CancellationToken.None);
        var second = await repository.ImportAsync([computer with { OperatingSystem = "Windows 11 Enterprise" }], CancellationToken.None);

        Assert.Equal(1, first.Imported);
        Assert.Equal(0, first.Updated);
        Assert.Equal(1, second.Updated);
        Assert.Empty(second.Conflicts);
    }

    [Fact]
    public async Task Import_retires_previous_identity_when_hostname_is_reused_and_clears_old_patch_state()
    {
        using var database = new TemporaryDatabase();
        var repository = new SqliteInventoryRepository(database.Path);
        var original = Computer("PC-01", Guid.NewGuid());
        var replacement = Computer("PC-01", Guid.NewGuid());

        await repository.ImportAsync([original], CancellationToken.None);
        await using (var connection = new Microsoft.Data.Sqlite.SqliteConnection(
            new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = database.Path }.ToString()))
        {
            await connection.OpenAsync();
            await using var seed = connection.CreateCommand();
            seed.CommandText = "UPDATE devices SET status = 'Compliant', last_scan_utc = '2026-12-01T00:00:00Z', ip_address = '10.0.0.5', subnet = '10.0.0.0/24' WHERE hostname = 'PC-01';";
            await seed.ExecuteNonQueryAsync();
        }

        var result = await repository.ImportAsync([replacement], CancellationToken.None);

        Assert.Equal(0, result.Imported);
        Assert.Equal(1, result.Updated);
        Assert.Empty(result.Conflicts);

        await using var verifyConnection = new Microsoft.Data.Sqlite.SqliteConnection(
            new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = database.Path }.ToString());
        await verifyConnection.OpenAsync();
        await using var verify = verifyConnection.CreateCommand();
        verify.CommandText = """
            SELECT
                (SELECT COUNT(*) FROM device_identity_history WHERE hostname = 'PC-01' AND object_guid = $oldGuid AND lifecycle_state = 'Retired'),
                (SELECT COUNT(*) FROM device_identity_history WHERE hostname = 'PC-01' AND object_guid = $newGuid AND lifecycle_state = 'Current'),
                (SELECT status FROM devices WHERE hostname = 'PC-01'),
                (SELECT last_scan_utc IS NULL FROM devices WHERE hostname = 'PC-01'),
                (SELECT ip_address FROM devices WHERE hostname = 'PC-01');
            """;
        verify.Parameters.AddWithValue("$oldGuid", original.ObjectGuid);
        verify.Parameters.AddWithValue("$newGuid", replacement.ObjectGuid);
        await using var reader = await verify.ExecuteReaderAsync();
        Assert.True(await reader.ReadAsync());
        Assert.Equal(1, reader.GetInt32(0));
        Assert.Equal(1, reader.GetInt32(1));
        Assert.Equal("Discovered", reader.GetString(2));
        Assert.Equal(1, reader.GetInt32(3));
        Assert.Equal("", reader.GetString(4));
    }

    [Fact]
    public async Task Import_rejects_same_ad_guid_under_a_different_hostname()
    {
        using var database = new TemporaryDatabase();
        var repository = new SqliteInventoryRepository(database.Path);
        var guid = Guid.NewGuid();
        await repository.ImportAsync([Computer("PC-01", guid)], CancellationToken.None);

        var result = await repository.ImportAsync([Computer("PC-RENAMED", guid)], CancellationToken.None);

        Assert.Single(result.Conflicts);
        Assert.Contains("already associated with PC-01", result.Conflicts[0]);
    }

    [Fact]
    public async Task Import_service_rejects_missing_or_duplicate_selected_guids()
    {
        var service = new InventoryImportService(new FakeInventoryRepository());
        var pc = Computer("PC-01", Guid.NewGuid());

        await Assert.ThrowsAsync<ArgumentException>(() =>
            service.ImportSelectedAsync([pc], [pc.ObjectGuid, pc.ObjectGuid], CancellationToken.None));
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.ImportSelectedAsync([pc], [Guid.NewGuid().ToString("D")], CancellationToken.None));
    }

    [Fact]
    public async Task Import_does_not_inherit_scan_state_from_legacy_unverified_inventory_row()
    {
        using var database = new TemporaryDatabase();
        var repository = new SqliteInventoryRepository(database.Path);
        await using (var connection = new Microsoft.Data.Sqlite.SqliteConnection(
            new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder
            {
                DataSource = database.Path,
                Mode = Microsoft.Data.Sqlite.SqliteOpenMode.ReadWriteCreate,
                Cache = Microsoft.Data.Sqlite.SqliteCacheMode.Shared,
                DefaultTimeout = 10
            }.ToString()))
        {
            await connection.OpenAsync();
            await using var seed = connection.CreateCommand();
            seed.CommandText = """
                INSERT INTO devices(hostname, operating_system, ip_address, subnet, status, last_scan_utc)
                VALUES ('PC-LEGACY', 'Windows 10', '10.0.0.9', '10.0.0.0/24', 'Compliant', '2026-12-01T00:00:00Z');
                """;
            await seed.ExecuteNonQueryAsync();
        }

        var result = await repository.ImportAsync([Computer("PC-LEGACY", Guid.NewGuid())], CancellationToken.None);

        Assert.Equal(1, result.Updated);
        Assert.Empty(result.Conflicts);
        await using var verifyConnection = new Microsoft.Data.Sqlite.SqliteConnection(
            new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder
            {
                DataSource = database.Path,
                Mode = Microsoft.Data.Sqlite.SqliteOpenMode.ReadWriteCreate,
                Cache = Microsoft.Data.Sqlite.SqliteCacheMode.Shared,
                DefaultTimeout = 10
            }.ToString());
        await verifyConnection.OpenAsync();
        await using var verify = verifyConnection.CreateCommand();
        verify.CommandText = """
            SELECT status, last_scan_utc IS NULL, ip_address, subnet
            FROM devices WHERE hostname = 'PC-LEGACY';
            """;
        await using var reader = await verify.ExecuteReaderAsync();
        Assert.True(await reader.ReadAsync());
        Assert.Equal("Discovered", reader.GetString(0));
        Assert.Equal(1, reader.GetInt32(1));
        Assert.Equal("", reader.GetString(2));
        Assert.Equal("", reader.GetString(3));
    }

    private static DiscoveredComputer Computer(string name, Guid guid) =>
        new(name, "Windows 11", $"CN={name},OU=Workstations,DC=example,DC=test",
            guid.ToString("D"), "Workstation", DateTimeOffset.UtcNow);

    private sealed class FakeInventoryRepository : IInventoryRepository
    {
        public Task<InventoryImportResult> ImportAsync(
            IReadOnlyList<DiscoveredComputer> computers, CancellationToken cancellationToken) =>
            Task.FromResult(new InventoryImportResult(computers.Count, 0, []));
    }

    private sealed class TemporaryDatabase : IDisposable
    {
        public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(),
            "patchbolt-test-" + Guid.NewGuid().ToString("N") + ".db");

        public void Dispose()
        {
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { File.Delete(Path + suffix); } catch (IOException) { }
        }
    }
}
