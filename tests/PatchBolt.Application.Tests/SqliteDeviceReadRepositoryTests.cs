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
                new DiscoveredComputer("PC-01", "Windows 11 Enterprise", "10.0.0.1", "10.0.0.0/24", Guid.NewGuid().ToString("D"), "CN=PC-01"),
                new DiscoveredComputer("PC-02", "Windows 10", "10.0.0.2", "10.0.0.0/24", Guid.NewGuid().ToString("D"), "CN=PC-02"),
                new DiscoveredComputer("SRV-01", "Windows Server 2022", "10.1.0.2", "10.1.0.0/24", Guid.NewGuid().ToString("D"), "CN=SRV-01")
            };
            await inventory.ImportAsync(computers, CancellationToken.None);

            await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path }.ToString()))
            {
                await connection.OpenAsync();
                await using var command = connection.CreateCommand();
                command.CommandText = """
                    UPDATE devices SET status = CASE hostname
                        WHEN 'PC-01' THEN 'Unknown'
                        WHEN 'PC-02' THEN 'Failed'
                        ELSE 'Unknown' END;
                    """;
                await command.ExecuteNonQueryAsync();
            }

            var repository = new SqliteDeviceReadRepository(path);
            var filtered = await repository.GetDevicesAsync(
                new DeviceFilter("pc", "windows 11", "10.0", "unknown", "AD identity matched"),
                CancellationToken.None);

            Assert.Equal("PC-01", Assert.Single(filtered).Hostname);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
            if (File.Exists(path + "-wal")) File.Delete(path + "-wal");
            if (File.Exists(path + "-shm")) File.Delete(path + "-shm");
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
                new DiscoveredComputer("PC-100", "Windows 11", "10.0.0.1", "10.0.0.0/24", Guid.NewGuid().ToString("D"), "CN=PC-100"),
                new DiscoveredComputer("PC-200", "Windows 11", "10.0.0.2", "10.0.0.0/24", Guid.NewGuid().ToString("D"), "CN=PC-200")
            }, CancellationToken.None);

            var repository = new SqliteDeviceReadRepository(path);
            var result = await repository.GetDevicesAsync(new DeviceFilter("PC_"), CancellationToken.None);

            Assert.Empty(result);
        }
        finally
        {
            if (File.Exists(path)) File.Delete(path);
            if (File.Exists(path + "-wal")) File.Delete(path + "-wal");
            if (File.Exists(path + "-shm")) File.Delete(path + "-shm");
        }
    }
}
