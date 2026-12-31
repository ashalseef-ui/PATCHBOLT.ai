using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class SavedInventoryViewTests
{
    [Fact]
    public async Task Saved_views_are_shared_and_preserve_filter_values()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-views-{Guid.NewGuid():N}.db");
        try
        {
            var repository = new SqliteSavedInventoryViewRepository(path);
            var filter = new DeviceFilter("pc-", "Windows 11", "10.20.0.0/24", "Unknown", "AD identity matched", "Never scanned", "Older than 30 days", "Workstation", "26100", "Enterprise", "Supported");
            var saved = await repository.CreateAsync("Windows 11 VLAN 20", "DOMAIN\\admin1", filter, CancellationToken.None);

            await Assert.ThrowsAsync<Microsoft.Data.Sqlite.SqliteException>(() =>
                repository.CreateAsync("Windows 11 VLAN 20", "DOMAIN\\admin1", filter, CancellationToken.None));

            var views = await repository.GetAllAsync(CancellationToken.None);
            var loaded = Assert.Single(views);
            Assert.Equal(saved.Id, loaded.Id);
            Assert.Equal("DOMAIN\\admin1", loaded.CreatedBy);
            Assert.Equal(filter, loaded.Filter);

            Assert.True(await repository.DeleteAsync(saved.Id, CancellationToken.None));
            Assert.Empty(await repository.GetAllAsync(CancellationToken.None));
            Assert.False(await repository.DeleteAsync(saved.Id, CancellationToken.None));
        }
        finally
        {
            TryDelete(path);
        }
    }

    [Theory]
    [InlineData("")]
    [InlineData("x")]
    [InlineData("This saved view name is intentionally much too long to be accepted")]
    public async Task Saved_view_name_is_validated(string name)
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-views-{Guid.NewGuid():N}.db");
        try
        {
            var repository = new SqliteSavedInventoryViewRepository(path);
            await Assert.ThrowsAsync<ArgumentException>(() =>
                repository.CreateAsync(name, "DOMAIN\\admin1", new DeviceFilter(), CancellationToken.None));
        }
        finally
        {
            TryDelete(path);
        }
    }

    private static void TryDelete(string path)
    {
        foreach (var suffix in new[] { "", "-wal", "-shm" })
            try { if (File.Exists(path + suffix)) File.Delete(path + suffix); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
    }
}
