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
            guid, "Workstation", DateTimeOffset.UtcNow, "10.0 (22631)");

        var first = await repository.ImportAsync([computer], CancellationToken.None);
        var second = await repository.ImportAsync([computer with
        {
            OperatingSystem = "Windows 11 Enterprise",
            OperatingSystemVersion = "10.0 (26100)"
        }], CancellationToken.None);

        Assert.Equal(1, first.Imported);
        Assert.Equal(0, first.Updated);
        Assert.Equal(1, second.Updated);
        Assert.Empty(second.Conflicts);

        await using var connection = new Microsoft.Data.Sqlite.SqliteConnection(
            new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder
            {
                DataSource = database.Path,
                Mode = Microsoft.Data.Sqlite.SqliteOpenMode.ReadWriteCreate,
                Cache = Microsoft.Data.Sqlite.SqliteCacheMode.Shared,
                DefaultTimeout = 10
            }.ToString());
        await connection.OpenAsync();
        await using var verify = connection.CreateCommand();
        verify.CommandText = "SELECT operating_system, operating_system_version FROM devices WHERE hostname = 'PC-01';";
        await using var reader = await verify.ExecuteReaderAsync();
        Assert.True(await reader.ReadAsync());
        Assert.Equal("Windows 11 Enterprise", reader.GetString(0));
        Assert.Equal("10.0 (26100)", reader.GetString(1));
    }

    [Fact]
    public async Task Import_requires_explicit_retirement_before_hostname_reuse()
    {
        using var database = new TemporaryDatabase();
        var repository = new SqliteInventoryRepository(database.Path);
        var original = Computer("PC-01", Guid.NewGuid());
        var replacement = Computer("PC-01", Guid.NewGuid());

        await repository.ImportAsync([original], CancellationToken.None);
        var refused = await repository.ImportAsync([replacement], CancellationToken.None);
        Assert.Equal(0, refused.Imported);
        Assert.Equal(0, refused.Updated);
        Assert.Single(refused.Conflicts);
        Assert.Contains("administrator must explicitly retire", refused.Conflicts[0]);

        Assert.True(await repository.RetireIdentityAsync("PC-01", original.ObjectGuid, CancellationToken.None));
        var imported = await repository.ImportAsync([replacement], CancellationToken.None);

        Assert.Equal(1, imported.Updated);
        Assert.Empty(imported.Conflicts);

        var history = await new SqliteDeviceIdentityHistoryReadRepository(database.Path)
            .GetByHostnameAsync("PC-01", CancellationToken.None);
        Assert.Equal(2, history.Count);
        Assert.Contains(history, item => item.ObjectGuid == original.ObjectGuid && item.LifecycleState == "Retired");
        Assert.Contains(history, item => item.ObjectGuid == replacement.ObjectGuid && item.LifecycleState == "Current");
    }

    [Fact]
    public async Task Retiring_identity_cancels_its_queued_target_and_releases_single_target_job_lock()
    {
        using var database = new TemporaryDatabase();
        var inventory = new SqliteInventoryRepository(database.Path);
        var jobs = new SqliteManualJobRepository(database.Path);
        var original = Computer("PC-RETIRE-01", Guid.NewGuid());
        await inventory.ImportAsync([original], CancellationToken.None);
        var queued = await jobs.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\operator",
            [(original.Name, original.ObjectGuid)], CancellationToken.None);

        Assert.True(await inventory.RetireIdentityAsync(original.Name, original.ObjectGuid, CancellationToken.None));

        var retiredJob = await jobs.GetAsync(queued.Id, CancellationToken.None);
        Assert.NotNull(retiredJob);
        Assert.Equal(ManualJobState.Cancelled, retiredJob.State);
        Assert.Equal(ManualJobState.Cancelled, Assert.Single(retiredJob.Targets).State);

        var replacementGuid = Guid.NewGuid().ToString("D");
        var replacementJob = await jobs.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\operator",
            [(original.Name, replacementGuid)], CancellationToken.None);
        Assert.Equal(ManualJobState.Queued, replacementJob.State);

        var audit = await new SqliteAuditReadRepository(database.Path).GetRecentAsync(
            20, "PatchBolt", "Manual job target cancelled", CancellationToken.None);
        Assert.Contains(audit, entry => entry.Outcome.Contains(queued.Id) && entry.Outcome.Contains(original.Name));
    }

    [Fact]
    public async Task Retiring_one_identity_in_multi_target_queued_job_preserves_other_targets()
    {
        using var database = new TemporaryDatabase();
        var inventory = new SqliteInventoryRepository(database.Path);
        var jobs = new SqliteManualJobRepository(database.Path);
        var first = Computer("PC-RETIRE-02", Guid.NewGuid());
        var second = Computer("PC-KEEP-02", Guid.NewGuid());
        await inventory.ImportAsync([first, second], CancellationToken.None);
        var queued = await jobs.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\operator",
            [(first.Name, first.ObjectGuid), (second.Name, second.ObjectGuid)], CancellationToken.None);

        Assert.True(await inventory.RetireIdentityAsync(first.Name, first.ObjectGuid, CancellationToken.None));

        var updated = await jobs.GetAsync(queued.Id, CancellationToken.None);
        Assert.NotNull(updated);
        Assert.Equal(ManualJobState.Queued, updated.State);
        Assert.Equal(ManualJobState.Cancelled, Assert.Single(updated.Targets, target => target.Hostname == first.Name).State);
        Assert.Equal(ManualJobState.Queued, Assert.Single(updated.Targets, target => target.Hostname == second.Name).State);

        var replacementJob = await jobs.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\operator",
            [(first.Name, Guid.NewGuid().ToString("D"))], CancellationToken.None);
        Assert.Equal(ManualJobState.Queued, replacementJob.State);

        Assert.True(await jobs.TryTransitionAsync(queued.Id, ManualJobState.Queued,
            ManualJobState.Running, "Worker started remaining targets", CancellationToken.None));
        Assert.True(await jobs.TryTransitionTargetAsync(queued.Id, second.Name,
            ManualJobState.Queued, ManualJobState.Running, "DOMAIN\\worker", "Target started", CancellationToken.None));
        Assert.True(await jobs.TryTransitionTargetAsync(queued.Id, second.Name,
            ManualJobState.Running, ManualJobState.Done, "DOMAIN\\worker", "Target completed", CancellationToken.None));
        var finalized = await jobs.GetAsync(queued.Id, CancellationToken.None);
        Assert.NotNull(finalized);
        Assert.Equal(ManualJobState.Incomplete, finalized.State);
    }

    [Fact]
    public async Task Retiring_identity_does_not_release_running_or_stop_requested_job_lock()
    {
        using var database = new TemporaryDatabase();
        var inventory = new SqliteInventoryRepository(database.Path);
        var jobs = new SqliteManualJobRepository(database.Path);
        var original = Computer("PC-RETIRE-03", Guid.NewGuid());
        await inventory.ImportAsync([original], CancellationToken.None);
        var queued = await jobs.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\operator",
            [(original.Name, original.ObjectGuid)], CancellationToken.None);
        Assert.True(await jobs.TryTransitionAsync(queued.Id, ManualJobState.Queued,
            ManualJobState.Running, "Worker started", CancellationToken.None));

        Assert.True(await inventory.RetireIdentityAsync(original.Name, original.ObjectGuid, CancellationToken.None));

        var active = await jobs.GetAsync(queued.Id, CancellationToken.None);
        Assert.NotNull(active);
        Assert.Equal(ManualJobState.Running, active.State);
        Assert.Equal(ManualJobState.Queued, Assert.Single(active.Targets).State);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            jobs.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\operator",
                [(original.Name, Guid.NewGuid().ToString("D"))], CancellationToken.None));
    }

    [Fact]
    public async Task Retire_identity_requires_matching_expected_ad_guid()
    {
        using var database = new TemporaryDatabase();
        var repository = new SqliteInventoryRepository(database.Path);
        var original = Computer("PC-01", Guid.NewGuid());
        await repository.ImportAsync([original], CancellationToken.None);

        Assert.False(await repository.RetireIdentityAsync("PC-01", Guid.NewGuid().ToString("D"), CancellationToken.None));
        Assert.False(await repository.RetireIdentityAsync("UNKNOWN-PC", original.ObjectGuid, CancellationToken.None));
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


    [Fact]
    public async Task Inventory_import_and_success_audit_commit_together()
    {
        using var database = new TemporaryDatabase();
        var repository = new SqliteInventoryRepository(database.Path);
        var computer = Computer("PC-AUDIT-01", Guid.NewGuid());

        var result = await repository.ImportAsync([computer], "DOMAIN\\admin", CancellationToken.None);

        Assert.Equal(1, result.Imported);
        var events = await new SqliteAuditReadRepository(database.Path).GetRecentAsync(
            10, "DOMAIN\\admin", "Active Directory inventory import", CancellationToken.None);
        var audit = Assert.Single(events);
        Assert.Contains("Imported 1", audit.Outcome);
        Assert.Equal("active-directory-inventory", audit.Resource);
    }

    [Fact]
    public async Task Inventory_import_rolls_back_when_success_audit_cannot_be_written()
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
            await using var trigger = connection.CreateCommand();
            trigger.CommandText = """
                CREATE TRIGGER reject_inventory_import_audit
                BEFORE INSERT ON audit_events
                WHEN NEW.action = 'Active Directory inventory import'
                BEGIN
                    SELECT RAISE(ABORT, 'audit unavailable');
                END;
                """;
            await trigger.ExecuteNonQueryAsync();
        }

        await Assert.ThrowsAsync<Microsoft.Data.Sqlite.SqliteException>(() =>
            repository.ImportAsync([Computer("PC-AUDIT-02", Guid.NewGuid())],
                "DOMAIN\\admin", CancellationToken.None));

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
        verify.CommandText = "SELECT COUNT(*) FROM devices WHERE hostname = 'PC-AUDIT-02';";
        Assert.Equal(0L, (long)(await verify.ExecuteScalarAsync())!);
    }

    private static DiscoveredComputer Computer(string name, Guid guid) =>
        new(name, "Windows 11", $"CN={name},OU=Workstations,DC=example,DC=test",
            guid.ToString("D"), "Workstation", DateTimeOffset.UtcNow);

    private sealed class FakeInventoryRepository : IInventoryRepository
    {
        public Task<InventoryImportResult> ImportAsync(
            IReadOnlyList<DiscoveredComputer> computers, CancellationToken cancellationToken) =>
            Task.FromResult(new InventoryImportResult(computers.Count, 0, []));

        public Task<InventoryImportResult> ImportAsync(
            IReadOnlyList<DiscoveredComputer> computers, string actor, CancellationToken cancellationToken) =>
            Task.FromResult(new InventoryImportResult(computers.Count, 0, []));

        public Task<bool> RetireIdentityAsync(
            string hostname, string expectedObjectGuid, CancellationToken cancellationToken) =>
            Task.FromResult(false);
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
