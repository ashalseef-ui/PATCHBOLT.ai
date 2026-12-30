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
    public async Task Import_rejects_hostname_reuse_with_different_ad_guid()
    {
        using var database = new TemporaryDatabase();
        var repository = new SqliteInventoryRepository(database.Path);
        var original = Computer("PC-01", Guid.NewGuid());
        var replacement = Computer("PC-01", Guid.NewGuid());

        await repository.ImportAsync([original], CancellationToken.None);
        var result = await repository.ImportAsync([replacement], CancellationToken.None);

        Assert.Equal(0, result.Imported);
        Assert.Equal(0, result.Updated);
        Assert.Single(result.Conflicts);
        Assert.Contains("different AD object GUID", result.Conflicts[0]);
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
