using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class DeviceIdentityHistoryTests
{
    [Fact]
    public async Task History_repository_returns_retired_and_current_identities_for_hostname()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-history-{Guid.NewGuid():N}.db");
        try
        {
            var inventory = new SqliteInventoryRepository(path);
            var original = Computer(Guid.NewGuid());
            var replacement = Computer(Guid.NewGuid());
            await inventory.ImportAsync([original], CancellationToken.None);
            var refused = await inventory.ImportAsync([replacement], CancellationToken.None);
            Assert.Single(refused.Conflicts);
            Assert.True(await inventory.RetireIdentityAsync("PC-HISTORY", original.ObjectGuid, CancellationToken.None));
            await inventory.ImportAsync([replacement], CancellationToken.None);

            var repository = new SqliteDeviceIdentityHistoryReadRepository(path);
            var history = await repository.GetByHostnameAsync("pc-history", CancellationToken.None);

            Assert.Equal(2, history.Count);
            Assert.Contains(history, item => item.ObjectGuid == original.ObjectGuid &&
                item.LifecycleState == "Retired" && item.RetiredUtc is not null);
            Assert.Contains(history, item => item.ObjectGuid == replacement.ObjectGuid &&
                item.LifecycleState == "Current" && item.RetiredUtc is null);
        }
        finally
        {
            using var connection = new Microsoft.Data.Sqlite.SqliteConnection(
                new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = path, Mode = Microsoft.Data.Sqlite.SqliteOpenMode.ReadWriteCreate, Cache = Microsoft.Data.Sqlite.SqliteCacheMode.Shared, DefaultTimeout = 10 }.ToString());
            Microsoft.Data.Sqlite.SqliteConnection.ClearPool(connection);
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { if (File.Exists(path + suffix)) File.Delete(path + suffix); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task History_repository_rejects_invalid_hostname()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-history-{Guid.NewGuid():N}.db");
        try
        {
            var repository = new SqliteDeviceIdentityHistoryReadRepository(path);
            await Assert.ThrowsAsync<ArgumentException>(() =>
                repository.GetByHostnameAsync(new string('x', 64), CancellationToken.None));
        }
        finally
        {
            using var connection = new Microsoft.Data.Sqlite.SqliteConnection(
                new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder { DataSource = path, Mode = Microsoft.Data.Sqlite.SqliteOpenMode.ReadWriteCreate, Cache = Microsoft.Data.Sqlite.SqliteCacheMode.Shared, DefaultTimeout = 10 }.ToString());
            Microsoft.Data.Sqlite.SqliteConnection.ClearPool(connection);
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { if (File.Exists(path + suffix)) File.Delete(path + suffix); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private static DiscoveredComputer Computer(Guid guid) =>
        new("PC-HISTORY", "Windows 11", "CN=PC-HISTORY,OU=Workstations,DC=example,DC=test",
            guid.ToString("D"), "Workstation", DateTimeOffset.UtcNow);
}
