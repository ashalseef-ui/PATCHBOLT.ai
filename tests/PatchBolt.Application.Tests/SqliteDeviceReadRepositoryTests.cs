using Microsoft.Data.Sqlite;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class SqliteDeviceReadRepositoryTests
{
    [Fact]
    public async Task Filters_are_applied_in_sql_and_combined_with_and_semantics()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-{Guid.NewGuid():N}.db");
        try
        {
            var inventory = new SqliteInventoryRepository(path);
            var computers = new[]
            {
                new DiscoveredComputer("PC-01", "Windows 11 Enterprise", "CN=PC-01", Guid.NewGuid().ToString("D"), "Workstation", null, "10.0 (26100)"),
                new DiscoveredComputer("PC-02", "Windows 10", "CN=PC-02", Guid.NewGuid().ToString("D"), "Workstation", null),
                new DiscoveredComputer("SRV-01", "Windows Server 2022", "CN=SRV-01", Guid.NewGuid().ToString("D"), "Member server", null)
            };
            await inventory.ImportAsync(computers, CancellationToken.None);

            await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared, DefaultTimeout = 10 }.ToString()))
            {
                await connection.OpenAsync();
                await using var command = connection.CreateCommand();
                command.CommandText = """
                    UPDATE devices SET
                        ip_address = CASE hostname
                            WHEN 'PC-01' THEN '10.0.0.1'
                            WHEN 'PC-02' THEN '10.0.0.2'
                            ELSE '10.1.0.2' END,
                        subnet = CASE hostname
                            WHEN 'PC-01' THEN '10.0.0.0/24'
                            WHEN 'PC-02' THEN '10.0.0.0/24'
                            ELSE '10.1.0.0/24' END,
                        status = CASE hostname
                            WHEN 'PC-01' THEN 'Unknown'
                            WHEN 'PC-02' THEN 'Failed'
                            ELSE 'Unknown' END,
                        last_scan_utc = CASE hostname
                            WHEN 'PC-01' THEN strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
                            WHEN 'PC-02' THEN strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-45 days')
                            ELSE NULL END;
                    """;
                await command.ExecuteNonQueryAsync();
            }

            var repository = new SqliteDeviceReadRepository(path);
            var filtered = await repository.GetDevicesAsync(
                new DeviceFilter("pc", "windows 11", "10.0", "unknown", "AD identity matched"),
                CancellationToken.None);

            Assert.Equal("PC-01", Assert.Single(filtered).Hostname);
            var buildFiltered = await repository.GetDevicesAsync(
                new DeviceFilter(OperatingSystem: "26100"), CancellationToken.None);
            var buildDevice = Assert.Single(buildFiltered);
            Assert.Equal("10.0 (26100)", buildDevice.OperatingSystemVersion);

            var buildOnly = await repository.GetDevicesAsync(
                new DeviceFilter(Build: "26100"), CancellationToken.None);
            Assert.Equal("PC-01", Assert.Single(buildOnly).Hostname);

            var editionFiltered = await repository.GetDevicesAsync(
                new DeviceFilter(Edition: "Enterprise"), CancellationToken.None);
            Assert.Equal("PC-01", Assert.Single(editionFiltered).Hostname);

            var dashboard = new DashboardService(repository);
            var supportedLifecycle = await dashboard.GetDevicesAsync(
                new DeviceFilter(LifecycleStatus: "Supported"), CancellationToken.None);
            Assert.Contains(supportedLifecycle, device => device.Hostname == "PC-01");

            var servers = await repository.GetDevicesAsync(new DeviceFilter(Role: "Member server"), CancellationToken.None);
            Assert.Equal("SRV-01", Assert.Single(servers).Hostname);

            var scanned = await repository.GetDevicesAsync(new DeviceFilter(ScanState: "Scanned"), CancellationToken.None);
            Assert.Equal(new[] { "PC-01", "PC-02" }, scanned.Select(device => device.Hostname));

            var neverScanned = await repository.GetDevicesAsync(new DeviceFilter(ScanState: "Never scanned"), CancellationToken.None);
            Assert.Equal("SRV-01", Assert.Single(neverScanned).Hostname);

            var recent = await repository.GetDevicesAsync(new DeviceFilter(ScanAge: "Last 24 hours"), CancellationToken.None);
            Assert.Equal("PC-01", Assert.Single(recent).Hostname);
            var stale = await repository.GetDevicesAsync(new DeviceFilter(ScanAge: "Older than 30 days"), CancellationToken.None);
            Assert.Equal("PC-02", Assert.Single(stale).Hostname);
        }
        finally
        {
            ClearDatabasePool(path);
            try { if (File.Exists(path)) File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            try { if (File.Exists(path + "-wal")) File.Delete(path + "-wal"); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            try { if (File.Exists(path + "-shm")) File.Delete(path + "-shm"); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task Search_treats_like_wildcards_as_literal_characters()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-{Guid.NewGuid():N}.db");
        try
        {
            var inventory = new SqliteInventoryRepository(path);
            await inventory.ImportAsync(new[]
            {
                new DiscoveredComputer("PC-100", "Windows 11", "CN=PC-100", Guid.NewGuid().ToString("D"), "Workstation", null),
                new DiscoveredComputer("PC-200", "Windows 11", "CN=PC-200", Guid.NewGuid().ToString("D"), "Workstation", null)
            }, CancellationToken.None);

            var repository = new SqliteDeviceReadRepository(path);
            var result = await repository.GetDevicesAsync(new DeviceFilter("PC_"), CancellationToken.None);

            Assert.Empty(result);
        }
        finally
        {
            ClearDatabasePool(path);
            try { if (File.Exists(path)) File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            try { if (File.Exists(path + "-wal")) File.Delete(path + "-wal"); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            try { if (File.Exists(path + "-shm")) File.Delete(path + "-shm"); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private static void ClearDatabasePool(string path)
    {
        using var connection = new SqliteConnection(
            new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared, DefaultTimeout = 10 }.ToString());
        SqliteConnection.ClearPool(connection);
    }
}
