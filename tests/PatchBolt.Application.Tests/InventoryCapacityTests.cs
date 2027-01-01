using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class InventoryCapacityTests
{
    [Fact]
    public async Task Inventory_supports_two_thousand_endpoints_and_concurrent_filtered_reads()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-capacity-{Guid.NewGuid():N}.db");
        try
        {
            var inventory = new SqliteInventoryRepository(path);
            var computers = Enumerable.Range(1, 2000)
                .Select(index => new DiscoveredComputer(
                    $"PC-{index:D4}",
                    index % 2 == 0 ? "Windows 11 Enterprise" : "Windows 10 Enterprise",
                    $"CN=PC-{index:D4}",
                    Guid.NewGuid().ToString("D"),
                    "Workstation",
                    null,
                    index % 2 == 0 ? "10.0 (26100)" : "10.0 (19045)"))
                .ToArray();

            var imported = await inventory.ImportAsync(computers, CancellationToken.None);
            Assert.Equal(2000, imported.Imported);
            Assert.Empty(imported.Conflicts);

            var repository = new SqliteDeviceReadRepository(path);
            var reads = Enumerable.Range(0, 8).Select(async index =>
            {
                return await repository.GetDevicesAsync(
                    new DeviceFilter(Search: index % 2 == 0 ? "PC-0" : "PC-1"),
                    CancellationToken.None);
            });
            var results = await Task.WhenAll(reads);

            for (var index = 0; index < results.Length; index++)
                Assert.Equal(index % 2 == 0 ? 999 : 1000, results[index].Count);

            Assert.Equal(2000, (await repository.GetDevicesAsync(null, CancellationToken.None)).Count);
            Assert.Equal(1000, (await repository.GetDevicesAsync(
                new DeviceFilter(OperatingSystem: "Windows 11"), CancellationToken.None)).Count);
        }
        finally
        {
            using var connection = new Microsoft.Data.Sqlite.SqliteConnection(
                new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder
                {
                    DataSource = path,
                    Mode = Microsoft.Data.Sqlite.SqliteOpenMode.ReadWriteCreate,
                    Cache = Microsoft.Data.Sqlite.SqliteCacheMode.Shared
                }.ToString());
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            try { if (File.Exists(path)) File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            try { if (File.Exists(path + "-wal")) File.Delete(path + "-wal"); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            try { if (File.Exists(path + "-shm")) File.Delete(path + "-shm"); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }
}
