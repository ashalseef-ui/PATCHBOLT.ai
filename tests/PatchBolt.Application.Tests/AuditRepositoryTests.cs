using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class AuditRepositoryTests
{
    [Fact]
    public async Task Audit_events_are_persisted_and_returned_newest_first_with_filters()
    {
        using var database = new TemporaryDatabase();
        var writer = new SqliteAuditWriter(database.Path);
        var reader = new SqliteAuditReadRepository(database.Path);

        await writer.WriteAsync("DOMAIN\\alice", "AD discovery", "Success: 3 computers", CancellationToken.None);
        await writer.WriteAsync("DOMAIN\\bob", "Inventory import", "Imported 2", CancellationToken.None);
        await writer.WriteAsync("DOMAIN\\alice", "Inventory import", "Conflict: object GUID mismatch", CancellationToken.None);

        var all = await reader.GetRecentAsync(200, null, null, CancellationToken.None);
        Assert.Equal(3, all.Count);
        Assert.Equal("DOMAIN\\alice", all[0].Actor);
        Assert.Equal("Inventory import", all[0].Action);

        var filtered = await reader.GetRecentAsync(200, "alice", "discovery", CancellationToken.None);
        Assert.Single(filtered);
        Assert.Equal("Success: 3 computers", filtered[0].Outcome);

        var today = DateOnly.FromDateTime(DateTime.UtcNow);
        var outcomeFiltered = await reader.GetRecentAsync(200, null, null, CancellationToken.None,
            today, today, "Conflict");
        Assert.Single(outcomeFiltered);
        Assert.Equal("Conflict: object GUID mismatch", outcomeFiltered[0].Outcome);

        var dateExcluded = await reader.GetRecentAsync(200, null, null, CancellationToken.None,
            today.AddDays(1), today.AddDays(2));
        Assert.Empty(dateExcluded);
    }

    [Fact]
    public async Task Audit_query_clamps_result_limit()
    {
        using var database = new TemporaryDatabase();
        var writer = new SqliteAuditWriter(database.Path);
        var reader = new SqliteAuditReadRepository(database.Path);

        for (var i = 0; i < 3; i++)
            await writer.WriteAsync("DOMAIN\\alice", "Test", $"Event {i}", CancellationToken.None);

        var result = await reader.GetRecentAsync(5000, null, null, CancellationToken.None);
        Assert.Equal(3, result.Count);
    }

    private sealed class TemporaryDatabase : IDisposable
    {
        public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(),
            "patchbolt-audit-test-" + Guid.NewGuid().ToString("N") + ".db");

        public void Dispose()
        {
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { File.Delete(Path + suffix); } catch (IOException) { }
        }
    }
}
