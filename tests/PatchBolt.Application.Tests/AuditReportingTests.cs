using Microsoft.Data.Sqlite;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class AuditQueryRulesTests
{
    private static bool Create(out AuditQuery query, out string error,
        int? take = null, string? actor = null, string? action = null, string? outcome = null,
        string? from = null, string? to = null, long? beforeId = null, string? resource = null, int maxTake = AuditQueryRules.MaxPageTake) =>
        AuditQueryRules.TryCreate(take, AuditQueryRules.DefaultPageTake, maxTake,
            actor, action, outcome, from, to, beforeId, resource, out query, out error);

    [Fact]
    public void Defaults_are_bounded_and_trimmed()
    {
        Assert.True(Create(out var query, out _, actor: "  alice  "));
        Assert.Equal(AuditQueryRules.DefaultPageTake, query.Take);
        Assert.Equal("alice", query.Actor);
        Assert.Null(query.FromUtc);
        Assert.Null(query.ToUtc);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(201)]
    public void Page_limit_outside_bounds_is_rejected(int take) =>
        Assert.False(Create(out _, out _, take: take));

    [Fact]
    public void Export_limit_is_bounded_at_5000()
    {
        Assert.True(Create(out _, out _, take: 5000, maxTake: AuditQueryRules.MaxExportTake));
        Assert.False(Create(out _, out var error, take: 5001, maxTake: AuditQueryRules.MaxExportTake));
        Assert.Contains("5000", error);
    }

    [Fact]
    public void Overlong_filters_are_rejected()
    {
        Assert.False(Create(out _, out _, actor: new string('a', 257)));
        Assert.False(Create(out _, out _, action: new string('a', 129)));
        Assert.False(Create(out _, out _, outcome: new string('a', 257)));
        Assert.False(Create(out _, out _, resource: new string('a', 257)));
    }

    [Fact]
    public void Control_characters_in_filters_are_rejected()
    {
        Assert.False(Create(out _, out _, action: "Inventory\u0000import"));
        Assert.False(Create(out _, out _, resource: "endpoint\u0000name"));
    }

    [Theory]
    [InlineData("not-a-date", null)]
    [InlineData(null, "2027-13-45")]
    [InlineData("1999-12-31", null)]
    [InlineData(null, "2200-01-01")]
    [InlineData("2027-01-02", "2027-01-01")]
    [InlineData("2027-01-01T00:00:00Z", "2027-01-01T00:00:00Z")]
    public void Invalid_or_reversed_date_ranges_are_rejected(string? from, string? to) =>
        Assert.False(Create(out _, out _, from: from, to: to));

    [Fact]
    public void Dates_without_offset_are_treated_as_utc_and_offsets_are_normalized()
    {
        Assert.True(Create(out var query, out _, from: "2027-01-01", to: "2027-01-01T12:00:00+03:00"));
        Assert.Equal(new DateTimeOffset(2027, 1, 1, 0, 0, 0, TimeSpan.Zero), query.FromUtc);
        Assert.Equal(new DateTimeOffset(2027, 1, 1, 9, 0, 0, TimeSpan.Zero), query.ToUtc);
        Assert.Equal(TimeSpan.Zero, query.ToUtc!.Value.Offset);
    }

    [Fact]
    public void Page_cursor_must_be_positive()
    {
        Assert.False(Create(out _, out _, beforeId: 0));
        Assert.True(Create(out var query, out _, beforeId: 42));
        Assert.Equal(42, query.BeforeId);
    }
}

public sealed class AuditReportingRepositoryTests
{
    [Fact]
    public async Task Date_range_is_inclusive_from_and_exclusive_to_across_stored_offsets()
    {
        using var database = new TemporaryAuditDatabase();
        var reader = new SqliteAuditReadRepository(database.Path);
        database.Insert("2026-12-31T23:59:59.9990000+00:00", "DOMAIN\\alice", "Before", "ok");
        database.Insert("2027-01-01T00:00:00.0000000+00:00", "DOMAIN\\alice", "Start", "ok");
        // 02:30 at +03:00 is 2026-12-31T23:30Z: outside the range despite its local date.
        database.Insert("2027-01-01T02:30:00.0000000+03:00", "DOMAIN\\alice", "Offset before", "ok");
        database.Insert("2027-01-01T23:59:59.0000000+00:00", "DOMAIN\\alice", "End of day", "ok");
        database.Insert("2027-01-02T00:00:00.0000000+00:00", "DOMAIN\\alice", "Next day", "ok");

        var page = await reader.QueryAsync(Query(from: "2027-01-01", to: "2027-01-02"), CancellationToken.None);

        Assert.Equal(new[] { "End of day", "Start" }, page.Events.Select(e => e.Action));
        Assert.False(page.HasMore);
    }

    [Fact]
    public async Task Actor_action_and_outcome_filters_combine_and_treat_wildcards_literally()
    {
        using var database = new TemporaryAuditDatabase();
        var writer = new SqliteAuditWriter(database.Path);
        var reader = new SqliteAuditReadRepository(database.Path);
        await writer.WriteAsync("DOMAIN\\alice", "Inventory import", "Rejected: stale selection", CancellationToken.None, "inventory:PC-01");
        await writer.WriteAsync("DOMAIN\\alice", "Inventory import", "Imported 2 computer(s)", CancellationToken.None);
        await writer.WriteAsync("DOMAIN\\bob", "Inventory import", "Rejected: stale selection", CancellationToken.None);
        await writer.WriteAsync("DOMAIN\\alice", "Manual scan blocked", "Rejected: 100% offline", CancellationToken.None);

        var combined = await reader.QueryAsync(Query(actor: "ALICE", action: "import", outcome: "rejected", resource: "PC-01"), CancellationToken.None);
        var single = Assert.Single(combined.Events);
        Assert.Equal("DOMAIN\\alice", single.Actor);
        Assert.Equal("Rejected: stale selection", single.Outcome);
        Assert.Equal("inventory:PC-01", single.Resource);
        Assert.Empty((await reader.QueryAsync(Query(resource: "PC-02"), CancellationToken.None)).Events);

        var literalPercent = await reader.QueryAsync(Query(outcome: "100%"), CancellationToken.None);
        Assert.Single(literalPercent.Events);
        Assert.DoesNotContain((await reader.QueryAsync(Query(outcome: "%"), CancellationToken.None)).Events,
            e => !e.Outcome.Contains('%'));
        Assert.Empty((await reader.QueryAsync(Query(actor: "_"), CancellationToken.None)).Events);
    }

    [Fact]
    public async Task Keyset_pagination_walks_all_matching_events_without_overlap()
    {
        using var database = new TemporaryAuditDatabase();
        var writer = new SqliteAuditWriter(database.Path);
        var reader = new SqliteAuditReadRepository(database.Path);
        for (var i = 0; i < 7; i++)
            await writer.WriteAsync("DOMAIN\\alice", i % 2 == 0 ? "Even" : "Odd", $"Event {i}", CancellationToken.None);

        var first = await reader.QueryAsync(Query(take: 2, action: "Even"), CancellationToken.None);
        Assert.Equal(new[] { "Event 6", "Event 4" }, first.Events.Select(e => e.Outcome));
        Assert.True(first.HasMore);
        Assert.Equal(first.Events[^1].Id, first.NextBeforeId);

        var second = await reader.QueryAsync(Query(take: 2, action: "Even", beforeId: first.NextBeforeId), CancellationToken.None);
        Assert.Equal(new[] { "Event 2", "Event 0" }, second.Events.Select(e => e.Outcome));
        Assert.False(second.HasMore);
        Assert.Null(second.NextBeforeId);
    }

    [Fact]
    public async Task Query_is_read_only_and_audit_rows_remain_append_only()
    {
        using var database = new TemporaryAuditDatabase();
        var writer = new SqliteAuditWriter(database.Path);
        var reader = new SqliteAuditReadRepository(database.Path);
        await writer.WriteAsync("DOMAIN\\alice", "Test", "ok", CancellationToken.None);
        await reader.QueryAsync(Query(), CancellationToken.None);

        using var connection = new SqliteConnection($"Data Source={database.Path}");
        connection.Open();
        using var delete = connection.CreateCommand();
        delete.CommandText = "DELETE FROM audit_events;";
        Assert.Throws<SqliteException>(() => delete.ExecuteNonQuery());
        Assert.Single((await reader.QueryAsync(Query(), CancellationToken.None)).Events);
    }

    [Fact]
    public async Task GetRecentAsync_date_and_outcome_parameters_use_inclusive_utc_days()
    {
        using var database = new TemporaryAuditDatabase();
        var reader = new SqliteAuditReadRepository(database.Path);
        database.Insert("2026-12-31T23:59:59.0000000+00:00", "DOMAIN\\alice", "Before", "Rejected: stale");
        database.Insert("2027-01-01T00:00:00.0000000+00:00", "DOMAIN\\alice", "Start", "Rejected: stale");
        database.Insert("2027-01-02T23:59:59.0000000+00:00", "DOMAIN\\alice", "Last day", "Rejected: 100% offline");
        database.Insert("2027-01-02T23:59:59.0000000+00:00", "DOMAIN\\alice", "Accepted", "Imported");
        database.Insert("2027-01-03T00:00:00.0000000+00:00", "DOMAIN\\alice", "After", "Rejected: stale");

        var events = await reader.GetRecentAsync(50, null, null, CancellationToken.None,
            new DateOnly(2027, 1, 1), new DateOnly(2027, 1, 2), "rejected");
        Assert.Equal(new[] { "Last day", "Start" }, events.Select(e => e.Action));

        var literal = await reader.GetRecentAsync(50, null, null, CancellationToken.None, outcome: "100%");
        Assert.Equal("Last day", Assert.Single(literal).Action);
    }

    private static AuditQuery Query(int take = 200, string? actor = null, string? action = null,
        string? outcome = null, string? from = null, string? to = null, long? beforeId = null, string? resource = null)
    {
        Assert.True(AuditQueryRules.TryCreate(take, AuditQueryRules.DefaultPageTake, AuditQueryRules.MaxExportTake,
            actor, action, outcome, from, to, beforeId, resource, out var query, out var error), error);
        return query;
    }
}

internal sealed class TemporaryAuditDatabase : IDisposable
{
    public string Path { get; } = System.IO.Path.Combine(System.IO.Path.GetTempPath(),
        "patchbolt-audit-report-test-" + Guid.NewGuid().ToString("N") + ".db");

    public TemporaryAuditDatabase() => SqliteSchemaInitializer.Initialize(Path);

    public void Insert(string occurred, string actor, string action, string outcome)
    {
        using var connection = new SqliteConnection($"Data Source={Path}");
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = "INSERT INTO audit_events (occurred_utc, actor, action, outcome) VALUES ($o, $a, $c, $r);";
        command.Parameters.AddWithValue("$o", occurred);
        command.Parameters.AddWithValue("$a", actor);
        command.Parameters.AddWithValue("$c", action);
        command.Parameters.AddWithValue("$r", outcome);
        command.ExecuteNonQuery();
    }

    public void Dispose()
    {
        SqliteConnection.ClearAllPools();
        foreach (var suffix in new[] { "", "-wal", "-shm" })
            try { File.Delete(Path + suffix); } catch (IOException) { }
    }
}
