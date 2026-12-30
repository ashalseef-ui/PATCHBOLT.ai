using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class EndpointIdentityBaselineRepositoryTests
{
    private const string Hardware = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    [Fact]
    public async Task Approval_persists_normalized_hardware_identity_and_approver()
    {
        using var db = new TemporaryDatabase();
        var adGuid = Guid.NewGuid();
        await new SqliteInventoryRepository(db.Path).ImportAsync([Computer(adGuid)], CancellationToken.None);
        var repo = new SqliteEndpointIdentityBaselineRepository(db.Path);
        var saved = await repo.ApproveAsync(new("pc-01", adGuid.ToString("D"), Hardware.ToUpperInvariant(), null, "EXAMPLE\\admin"), CancellationToken.None);
        Assert.Equal("PC-01", saved.Hostname);
        Assert.Equal(Hardware, saved.HardwareUuid);
        Assert.Equal("EXAMPLE\\admin", saved.ApprovedBy);
        Assert.Equal(saved, await repo.GetCurrentAsync("PC-01", CancellationToken.None));
    }

    [Fact]
    public async Task Approval_rejects_placeholder_hardware_uuid()
    {
        using var db = new TemporaryDatabase();
        var adGuid = Guid.NewGuid();
        await new SqliteInventoryRepository(db.Path).ImportAsync([Computer(adGuid)], CancellationToken.None);
        var repo = new SqliteEndpointIdentityBaselineRepository(db.Path);
        await Assert.ThrowsAsync<ArgumentException>(() => repo.ApproveAsync(
            new("PC-01", adGuid.ToString("D"), "03000200-0400-0500-0006-000700080009", null, "EXAMPLE\\admin"), CancellationToken.None));
    }

    [Fact]
    public async Task Approval_requires_current_matching_inventory_identity()
    {
        using var db = new TemporaryDatabase();
        await new SqliteInventoryRepository(db.Path).ImportAsync([Computer(Guid.NewGuid())], CancellationToken.None);
        var repo = new SqliteEndpointIdentityBaselineRepository(db.Path);
        await Assert.ThrowsAsync<InvalidOperationException>(() => repo.ApproveAsync(
            new("PC-01", Guid.NewGuid().ToString("D"), Hardware, null, "EXAMPLE\\admin"), CancellationToken.None));
    }

    [Fact]
    public async Task Existing_baseline_requires_explicit_retirement_before_replacement()
    {
        using var db = new TemporaryDatabase();
        var adGuid = Guid.NewGuid();
        await new SqliteInventoryRepository(db.Path).ImportAsync([Computer(adGuid)], CancellationToken.None);
        var repo = new SqliteEndpointIdentityBaselineRepository(db.Path);
        var first = await repo.ApproveAsync(new("PC-01", adGuid.ToString("D"), Hardware, null, "EXAMPLE\\admin"), CancellationToken.None);
        await Assert.ThrowsAsync<InvalidOperationException>(() => repo.ApproveAsync(
            new("PC-01", adGuid.ToString("D"), "bbbbbbbb-cccc-dddd-eeee-ffffffffffff", null, "EXAMPLE\\admin"), CancellationToken.None));
        Assert.False(await repo.RetireAsync("PC-01", Guid.NewGuid().ToString("D"), "EXAMPLE\\admin", CancellationToken.None));
        Assert.True(await repo.RetireAsync("PC-01", adGuid.ToString("D"), "EXAMPLE\\admin", CancellationToken.None));
        Assert.Null(await repo.GetCurrentAsync("PC-01", CancellationToken.None));
        var replacement = await repo.ApproveAsync(new("PC-01", adGuid.ToString("D"), "bbbbbbbb-cccc-dddd-eeee-ffffffffffff", null, "EXAMPLE\\admin"), CancellationToken.None);
        Assert.NotEqual(first.Id, replacement.Id);
    }

    private static DiscoveredComputer Computer(Guid guid) =>
        new("PC-01", "Windows 11", "CN=PC-01,OU=Workstations,DC=example,DC=test", guid.ToString("D"), "Workstation", DateTimeOffset.UtcNow);

    private sealed class TemporaryDatabase : IDisposable
    {
        public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "patchbolt-baseline-" + Guid.NewGuid().ToString("N") + ".db");
        public void Dispose()
        {
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { File.Delete(Path + suffix); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }
}
