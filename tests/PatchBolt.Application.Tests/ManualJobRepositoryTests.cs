using Microsoft.Data.Sqlite;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class ManualJobRepositoryTests
{
    [Fact]
    public async Task Job_is_persisted_with_target_identity_snapshot_and_correlation_id()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            var created = await repository.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\operator",
                [("PC-01", Guid.NewGuid().ToString("D"))], CancellationToken.None);

            var loaded = await repository.GetAsync(created.Id, CancellationToken.None);
            Assert.NotNull(loaded);
            Assert.Equal(ManualJobState.Queued, loaded.State);
            Assert.Equal(ManualJobType.OnlineScan, loaded.Type);
            Assert.Equal("DOMAIN\\operator", loaded.RequestedBy);
            Assert.False(string.IsNullOrWhiteSpace(loaded.CorrelationId));
            Assert.Equal("PC-01", Assert.Single(loaded.Targets).Hostname);

            var audit = await new SqliteAuditReadRepository(path)
                .GetRecentAsync(10, "DOMAIN\\operator", "Manual scan job queued", CancellationToken.None);
            var auditEvent = Assert.Single(audit);
            Assert.Contains(created.Id, auditEvent.Outcome);
            Assert.Contains("no endpoint contacted", auditEvent.Outcome, StringComparison.OrdinalIgnoreCase);
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public async Task Active_endpoint_lock_prevents_duplicate_jobs_and_partial_batch_creation()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            var guid = Guid.NewGuid().ToString("D");
            await repository.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\operator",
                [("PC-01", guid)], CancellationToken.None);

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                repository.CreateAsync(ManualJobType.OfflineScan, "DOMAIN\\operator",
                    [("PC-02", Guid.NewGuid().ToString("D")), ("PC-01", guid)], CancellationToken.None));

            var second = await repository.CreateAsync(ManualJobType.OfflineScan, "DOMAIN\\operator",
                [("PC-02", Guid.NewGuid().ToString("D"))], CancellationToken.None);
            Assert.Equal(ManualJobState.Queued, second.State);
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public async Task Job_transition_uses_expected_state_and_releases_endpoint_lock_when_terminal()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            var created = await repository.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\operator",
                [("PC-01", Guid.NewGuid().ToString("D"))], CancellationToken.None);

            Assert.True(await repository.TryTransitionAsync(created.Id, ManualJobState.Queued,
                ManualJobState.Running, "Started", CancellationToken.None));
            Assert.False(await repository.TryTransitionAsync(created.Id, ManualJobState.Queued,
                ManualJobState.Cancelled, "Stale state", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(created.Id, "PC-01",
                ManualJobState.Queued, ManualJobState.Running, "DOMAIN\\worker", "Scan started.", CancellationToken.None));
            Assert.True(await repository.TryTransitionAsync(created.Id, ManualJobState.Running,
                ManualJobState.StopRequested, "Operator requested stop", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(created.Id, "PC-01",
                ManualJobState.Running, ManualJobState.StopRequested, "DOMAIN\\worker", "Stop requested.", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(created.Id, "PC-01",
                ManualJobState.StopRequested, ManualJobState.Cancelled, "DOMAIN\\worker", "Stop confirmed.", CancellationToken.None));

            var loaded = await repository.GetAsync(created.Id, CancellationToken.None);
            Assert.NotNull(loaded);
            Assert.Equal(ManualJobState.Cancelled, loaded.State);
            Assert.NotNull(loaded.StartedUtc);
            Assert.NotNull(loaded.FinishedUtc);
            Assert.Equal(ManualJobState.Cancelled, Assert.Single(loaded.Targets).State);
            var targetFinalizationAudit = await new SqliteAuditReadRepository(path).GetRecentAsync(
                10, "DOMAIN\\worker", "Manual job target cancelled", CancellationToken.None);
            Assert.Contains(targetFinalizationAudit, entry =>
                entry.Outcome.Contains(created.Id) &&
                entry.Outcome.Contains("PC-01") &&
                entry.Outcome.Contains("previous state StopRequested") &&
                entry.Outcome.Contains("new state Cancelled"));

            var next = await repository.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\operator",
                [("PC-01", Guid.NewGuid().ToString("D"))], CancellationToken.None);
            Assert.Equal(ManualJobState.Queued, next.State);
        }
        finally { TryDelete(path); }
    }


    [Fact]
    public async Task Concurrent_lifecycle_requests_apply_exactly_one_expected_state_transition()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            var job = await repository.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\operator",
                [("PC-LIFECYCLE-RACE", Guid.NewGuid().ToString("D"))], CancellationToken.None);

            var results = await Task.WhenAll(
                repository.TryTransitionAsync(job.Id, ManualJobState.Queued, ManualJobState.Running,
                    "DOMAIN\\admin-a", "Start requested.", CancellationToken.None),
                repository.TryTransitionAsync(job.Id, ManualJobState.Queued, ManualJobState.Cancelled,
                    "DOMAIN\\admin-b", "Cancel requested.", CancellationToken.None));

            Assert.Single(results, result => result);
            var persisted = await repository.GetAsync(job.Id, CancellationToken.None);
            Assert.NotNull(persisted);
            Assert.Contains(persisted!.State, new[] { ManualJobState.Running, ManualJobState.Cancelled });
            Assert.Equal(
                persisted.State == ManualJobState.Cancelled ? ManualJobState.Cancelled : ManualJobState.Queued,
                Assert.Single(persisted.Targets).State);
            var audit = await new SqliteAuditReadRepository(path).GetRecentAsync(
                10, null, null, CancellationToken.None);
            Assert.Single(audit, entry =>
                entry.Outcome.Contains(job.Id, StringComparison.Ordinal) &&
                (entry.Action == "Manual job started" || entry.Action == "Manual job cancelled"));
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public async Task Concurrent_job_creation_for_same_endpoint_allows_only_one_owner()
    {
        var path = NewDatabasePath();
        try
        {
            var firstRepository = new SqliteManualJobRepository(path);
            var secondRepository = new SqliteManualJobRepository(path);
            var guid = Guid.NewGuid().ToString("D");

            async Task<bool> TryCreate(SqliteManualJobRepository repository)
            {
                try
                {
                    await repository.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\operator",
                        [("PC-RACE", guid)], CancellationToken.None);
                    return true;
                }
                catch (InvalidOperationException)
                {
                    return false;
                }
            }

            var results = await Task.WhenAll(TryCreate(firstRepository), TryCreate(secondRepository));
            Assert.Single(results, result => result);
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public async Task Per_endpoint_progress_is_persisted_only_while_job_is_active()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            var job = await repository.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\operator",
                [("PC-PROGRESS", Guid.NewGuid().ToString("D"))], CancellationToken.None);

            Assert.False(await repository.UpdateTargetProgressAsync(job.Id, "PC-PROGRESS", 10, "Too early", CancellationToken.None));
            Assert.True(await repository.TryTransitionAsync(job.Id, ManualJobState.Queued,
                ManualJobState.Running, "Started", CancellationToken.None));
            Assert.False(await repository.UpdateTargetProgressAsync(job.Id, "PC-PROGRESS", 10, "Target has not started", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-PROGRESS",
                ManualJobState.Queued, ManualJobState.Running, "DOMAIN\\worker", "Target started", CancellationToken.None));
            Assert.True(await repository.UpdateTargetProgressAsync(job.Id, "PC-PROGRESS", 37, "Checking Windows Update Agent", CancellationToken.None));
            Assert.False(await repository.UpdateTargetProgressAsync(job.Id, "PC-PROGRESS", 101, "Invalid percentage", CancellationToken.None));

            var loaded = await repository.GetAsync(job.Id, CancellationToken.None);
            Assert.NotNull(loaded);
            var target = Assert.Single(loaded!.Targets);
            Assert.Equal(37, target.ProgressPercent);
            Assert.Equal("Checking Windows Update Agent", target.ProgressMessage);

            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-PROGRESS",
                ManualJobState.Running, ManualJobState.Done, "DOMAIN\\worker", "Target scan completed", CancellationToken.None));
            var completedJob = await repository.GetAsync(job.Id, CancellationToken.None);
            Assert.NotNull(completedJob);
            Assert.Equal(ManualJobState.Done, completedJob.State);
            Assert.False(await repository.UpdateTargetProgressAsync(job.Id, "PC-PROGRESS", 100, "Late update", CancellationToken.None));
        }
        finally { TryDelete(path); }
    }
    [Fact]
    public async Task Job_cannot_be_marked_done_while_any_target_is_unfinished()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            var job = await repository.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\operator",
                [
                    ("PC-DONE-01", Guid.NewGuid().ToString("D")),
                    ("PC-DONE-02", Guid.NewGuid().ToString("D"))
                ], CancellationToken.None);

            Assert.True(await repository.TryTransitionAsync(job.Id, ManualJobState.Queued,
                ManualJobState.Running, "Started", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-DONE-01",
                ManualJobState.Queued, ManualJobState.Running, "DOMAIN\\worker", "Started", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-DONE-01",
                ManualJobState.Running, ManualJobState.Done, "DOMAIN\\worker", "Completed", CancellationToken.None));

            Assert.False(await repository.TryTransitionAsync(job.Id, ManualJobState.Running,
                ManualJobState.Done, "Incorrectly complete", CancellationToken.None));

            var stillRunning = await repository.GetAsync(job.Id, CancellationToken.None);
            Assert.NotNull(stillRunning);
            Assert.Equal(ManualJobState.Running, stillRunning.State);
            Assert.Equal(ManualJobState.Done, stillRunning.Targets.Single(x => x.Hostname == "PC-DONE-01").State);
            Assert.Equal(ManualJobState.Queued, stillRunning.Targets.Single(x => x.Hostname == "PC-DONE-02").State);

            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-DONE-02",
                ManualJobState.Queued, ManualJobState.Running, "DOMAIN\\worker", "Started", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-DONE-02",
                ManualJobState.Running, ManualJobState.Done, "DOMAIN\\worker", "Completed", CancellationToken.None));

            var completed = await repository.GetAsync(job.Id, CancellationToken.None);
            Assert.NotNull(completed);
            Assert.Equal(ManualJobState.Done, completed.State);
            Assert.All(completed.Targets, target => Assert.Equal(ManualJobState.Done, target.State));
            var completionAudit = await new SqliteAuditReadRepository(path).GetRecentAsync(
                10, "DOMAIN\\worker", "Manual job completed", CancellationToken.None);
            Assert.Contains(completionAudit, entry => entry.Outcome.Contains(job.Id));

            var reusable = await repository.CreateAsync(ManualJobType.OfflineScan, "DOMAIN\\operator",
                [("PC-DONE-01", Guid.NewGuid().ToString("D")), ("PC-DONE-02", Guid.NewGuid().ToString("D"))],
                CancellationToken.None);
            Assert.Equal(ManualJobState.Queued, reusable.State);
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public async Task Invalid_target_identity_is_rejected_before_job_creation()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            await Assert.ThrowsAsync<ArgumentException>(() =>
                repository.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\operator",
                    [("bad/name", Guid.NewGuid().ToString("D"))], CancellationToken.None));
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public async Task Recent_job_history_is_bounded_and_can_be_scoped_to_requester()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            await repository.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\alice",
                [("PC-A1", Guid.NewGuid().ToString("D"))], CancellationToken.None);
            await repository.CreateAsync(ManualJobType.OfflineScan, "DOMAIN\\bob",
                [("PC-B1", Guid.NewGuid().ToString("D"))], CancellationToken.None);
            await repository.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\alice",
                [("PC-A2", Guid.NewGuid().ToString("D"))], CancellationToken.None);

            var alice = await repository.GetRecentAsync(50, "DOMAIN\\alice", CancellationToken.None);
            var all = await repository.GetRecentAsync(500, null, CancellationToken.None);

            Assert.Equal(2, alice.Count);
            Assert.All(alice, job => Assert.Equal("DOMAIN\\alice", job.RequestedBy));
            Assert.Equal(3, all.Count);
        }
        finally { TryDelete(path); }
    }


    [Fact]
    public async Task Current_inventory_identity_is_checked_inside_job_creation_transaction()
    {
        var path = NewDatabasePath();
        try
        {
            var jobs = new SqliteManualJobRepository(path);
            var inventory = new SqliteInventoryRepository(path);
            var currentGuid = Guid.NewGuid().ToString("D");
            await inventory.ImportAsync(
                [new DiscoveredComputer("PC-IDENTITY", "Windows 11", "CN=PC-IDENTITY,OU=Workstations,DC=example,DC=test",
                    currentGuid, "Workstation", DateTimeOffset.UtcNow)],
                CancellationToken.None);

            var accepted = await jobs.CreateForCurrentInventoryAsync(
                ManualJobType.OnlineScan, "DOMAIN\\operator",
                [("PC-IDENTITY", currentGuid)], CancellationToken.None);
            Assert.Equal(ManualJobState.Queued, accepted.State);

            var replacementGuid = Guid.NewGuid().ToString("D");
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                jobs.CreateForCurrentInventoryAsync(
                    ManualJobType.OfflineScan, "DOMAIN\\operator",
                    [("PC-IDENTITY", replacementGuid)], CancellationToken.None));

            var history = await jobs.GetRecentAsync(10, null, CancellationToken.None);
            Assert.Single(history);
            Assert.Equal(currentGuid, Assert.Single(history[0].Targets).AdObjectGuid);
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public async Task Job_creation_rolls_back_when_audit_insert_fails()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadWrite, Cache = SqliteCacheMode.Shared
            }.ToString()))
            {
                await connection.OpenAsync();
                await using var dropAudit = connection.CreateCommand();
                dropAudit.CommandText = "DROP TABLE audit_events;";
                await dropAudit.ExecuteNonQueryAsync();
            }

            await Assert.ThrowsAsync<SqliteException>(() => repository.CreateAsync(
                ManualJobType.OnlineScan, @"DOMAIN\operator",
                [("PC-AUDIT-FAIL", Guid.NewGuid().ToString("D"))], CancellationToken.None));

            Assert.Empty(await repository.GetRecentAsync(10, null, CancellationToken.None));
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public async Task Job_transition_and_audit_are_committed_atomically()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            var job = await repository.CreateAsync(ManualJobType.OnlineScan, @"DOMAIN\\operator",
                [("PC-TRANSITION-AUDIT", Guid.NewGuid().ToString("D"))], CancellationToken.None);

            Assert.True(await repository.TryTransitionAsync(job.Id, ManualJobState.Queued,
                ManualJobState.Cancelled, @"DOMAIN\\operator", "Cancelled before execution.",
                CancellationToken.None));

            var audit = await new SqliteAuditReadRepository(path)
                .GetRecentAsync(10, @"DOMAIN\\operator", "Manual job cancelled", CancellationToken.None);
            var entry = Assert.Single(audit);
            Assert.Contains(job.Id, entry.Outcome);
            Assert.Contains("Cancelled", entry.Outcome);
            Assert.Equal(ManualJobState.Cancelled, (await repository.GetAsync(job.Id, CancellationToken.None))!.State);
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public async Task Job_transition_rolls_back_when_audit_insert_fails()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            var job = await repository.CreateAsync(ManualJobType.OnlineScan, @"DOMAIN\\operator",
                [("PC-TRANSITION-FAIL", Guid.NewGuid().ToString("D"))], CancellationToken.None);
            await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadWrite, Cache = SqliteCacheMode.Shared
            }.ToString()))
            {
                await connection.OpenAsync();
                await using var dropAudit = connection.CreateCommand();
                dropAudit.CommandText = "DROP TABLE audit_events;";
                await dropAudit.ExecuteNonQueryAsync();
            }

            await Assert.ThrowsAsync<SqliteException>(() => repository.TryTransitionAsync(
                job.Id, ManualJobState.Queued, ManualJobState.Cancelled,
                @"DOMAIN\\operator", "Cancelled before execution.", CancellationToken.None));

            Assert.Equal(ManualJobState.Queued, (await repository.GetAsync(job.Id, CancellationToken.None))!.State);
        }
        finally { TryDelete(path); }
    }


    [Fact]
    public async Task Target_transition_is_isolated_audited_and_releases_only_its_endpoint_lock()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            var firstGuid = Guid.NewGuid().ToString("D");
            var secondGuid = Guid.NewGuid().ToString("D");
            var job = await repository.CreateAsync(ManualJobType.OnlineScan, @"DOMAIN\\operator",
                [("PC-TARGET-01", firstGuid), ("PC-TARGET-02", secondGuid)], CancellationToken.None);
            Assert.True(await repository.TryTransitionAsync(job.Id, ManualJobState.Queued,
                ManualJobState.Running, @"DOMAIN\\operator", "Worker started.", CancellationToken.None));

            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-TARGET-01",
                ManualJobState.Queued, ManualJobState.Running, @"DOMAIN\\worker", "Scan started.",
                CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-TARGET-01",
                ManualJobState.Running, ManualJobState.Done, @"DOMAIN\\worker", "Scan verified.",
                CancellationToken.None));

            var loaded = await repository.GetAsync(job.Id, CancellationToken.None);
            Assert.NotNull(loaded);
            Assert.Equal(ManualJobState.Done, loaded!.Targets.Single(x => x.Hostname == "PC-TARGET-01").State);
            Assert.Equal(ManualJobState.Queued, loaded.Targets.Single(x => x.Hostname == "PC-TARGET-02").State);

            var next = await repository.CreateAsync(ManualJobType.OfflineScan, @"DOMAIN\\operator",
                [("PC-TARGET-01", Guid.NewGuid().ToString("D"))], CancellationToken.None);
            Assert.Equal(ManualJobState.Queued, next.State);
            await Assert.ThrowsAsync<InvalidOperationException>(() => repository.CreateAsync(
                ManualJobType.OfflineScan, @"DOMAIN\\operator",
                [("PC-TARGET-02", Guid.NewGuid().ToString("D"))], CancellationToken.None));

            var audit = await new SqliteAuditReadRepository(path).GetRecentAsync(
                10, @"DOMAIN\\worker", "Manual job target completed", CancellationToken.None);
            Assert.Contains(audit, x => x.Outcome.Contains(job.Id) && x.Outcome.Contains("PC-TARGET-01"));
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public async Task Target_transition_rolls_back_when_audit_insert_fails()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            var job = await repository.CreateAsync(ManualJobType.OnlineScan, @"DOMAIN\\operator",
                [("PC-TARGET-AUDIT", Guid.NewGuid().ToString("D"))], CancellationToken.None);
            Assert.True(await repository.TryTransitionAsync(job.Id, ManualJobState.Queued,
                ManualJobState.Running, @"DOMAIN\\operator", "Started.", CancellationToken.None));

            await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadWrite, Cache = SqliteCacheMode.Shared
            }.ToString()))
            {
                await connection.OpenAsync();
                await using var dropAudit = connection.CreateCommand();
                dropAudit.CommandText = "DROP TABLE audit_events;";
                await dropAudit.ExecuteNonQueryAsync();
            }

            await Assert.ThrowsAsync<SqliteException>(() => repository.TryTransitionTargetAsync(
                job.Id, "PC-TARGET-AUDIT", ManualJobState.Queued, ManualJobState.Running,
                @"DOMAIN\\worker", "Started.", CancellationToken.None));
            var loaded = await repository.GetAsync(job.Id, CancellationToken.None);
            Assert.Equal(ManualJobState.Queued, Assert.Single(loaded!.Targets).State);
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public async Task Stop_requested_job_never_starts_queued_targets_and_finalizes_after_safe_cancellation()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            var job = await repository.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\\\operator",
                [
                    ("PC-STOP-01", Guid.NewGuid().ToString("D")),
                    ("PC-STOP-02", Guid.NewGuid().ToString("D"))
                ], CancellationToken.None);

            Assert.True(await repository.TryTransitionAsync(job.Id, ManualJobState.Queued,
                ManualJobState.Running, "DOMAIN\\\\operator", "Worker started.", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-STOP-01",
                ManualJobState.Queued, ManualJobState.Running, "DOMAIN\\\\worker", "Target started.", CancellationToken.None));
            Assert.True(await repository.TryTransitionAsync(job.Id, ManualJobState.Running,
                ManualJobState.StopRequested, "DOMAIN\\\\operator", "Stop requested.", CancellationToken.None));

            Assert.False(await repository.TryTransitionTargetAsync(job.Id, "PC-STOP-02",
                ManualJobState.Queued, ManualJobState.Running, "DOMAIN\\\\worker", "Must not start.", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-STOP-02",
                ManualJobState.Queued, ManualJobState.Cancelled, "DOMAIN\\\\worker", "Never started; safely cancelled.", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-STOP-01",
                ManualJobState.Running, ManualJobState.StopRequested, "DOMAIN\\\\worker", "Stop acknowledged.", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-STOP-01",
                ManualJobState.StopRequested, ManualJobState.Cancelled, "DOMAIN\\\\worker", "Safe stop confirmed.", CancellationToken.None));

            var completed = await repository.GetAsync(job.Id, CancellationToken.None);
            Assert.NotNull(completed);
            Assert.Equal(ManualJobState.Cancelled, completed.State);
            Assert.All(completed.Targets, target => Assert.Equal(ManualJobState.Cancelled, target.State));
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public async Task Final_target_failure_marks_parent_failed_and_releases_all_endpoint_locks()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            var firstGuid = Guid.NewGuid().ToString("D");
            var secondGuid = Guid.NewGuid().ToString("D");
            var job = await repository.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\\\operator",
                [("PC-RESULT-01", firstGuid), ("PC-RESULT-02", secondGuid)], CancellationToken.None);

            Assert.True(await repository.TryTransitionAsync(job.Id, ManualJobState.Queued,
                ManualJobState.Running, "DOMAIN\\\\operator", "Worker started.", CancellationToken.None));

            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-RESULT-01",
                ManualJobState.Queued, ManualJobState.Running, "DOMAIN\\\\worker", "Target started.", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-RESULT-01",
                ManualJobState.Running, ManualJobState.Done, "DOMAIN\\\\worker", "Scan completed.", CancellationToken.None));

            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-RESULT-02",
                ManualJobState.Queued, ManualJobState.Running, "DOMAIN\\\\worker", "Target started.", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-RESULT-02",
                ManualJobState.Running, ManualJobState.Failed, "DOMAIN\\\\worker", "Scan failed.", CancellationToken.None));

            var completed = await repository.GetAsync(job.Id, CancellationToken.None);
            Assert.NotNull(completed);
            Assert.Equal(ManualJobState.Failed, completed.State);
            Assert.NotNull(completed.FinishedUtc);
            Assert.Equal(ManualJobState.Done, completed.Targets.Single(x => x.Hostname == "PC-RESULT-01").State);
            Assert.Equal(ManualJobState.Failed, completed.Targets.Single(x => x.Hostname == "PC-RESULT-02").State);

            var audit = await new SqliteAuditReadRepository(path).GetRecentAsync(
                20, "DOMAIN\\\\worker", "Manual job failed", CancellationToken.None);
            Assert.Contains(audit, entry =>
                entry.Outcome.Contains(job.Id) &&
                entry.Outcome.Contains("previous state Running") &&
                entry.Outcome.Contains("new state Failed"));

            var reusable = await repository.CreateAsync(ManualJobType.OfflineScan, "DOMAIN\\\\operator",
                [("PC-RESULT-01", Guid.NewGuid().ToString("D")),
                 ("PC-RESULT-02", Guid.NewGuid().ToString("D"))], CancellationToken.None);
            Assert.Equal(ManualJobState.Queued, reusable.State);
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public async Task Mixed_success_and_cancellation_marks_parent_incomplete_and_releases_all_endpoint_locks()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            var job = await repository.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\\\operator",
                [("PC-MIXED-01", Guid.NewGuid().ToString("D")),
                 ("PC-MIXED-02", Guid.NewGuid().ToString("D"))], CancellationToken.None);

            Assert.True(await repository.TryTransitionAsync(job.Id, ManualJobState.Queued,
                ManualJobState.Running, "DOMAIN\\\\operator", "Worker started.", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-MIXED-01",
                ManualJobState.Queued, ManualJobState.Running, "DOMAIN\\\\worker", "Target started.", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-MIXED-01",
                ManualJobState.Running, ManualJobState.Done, "DOMAIN\\\\worker", "Scan completed.", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-MIXED-02",
                ManualJobState.Queued, ManualJobState.Cancelled, "DOMAIN\\\\worker", "Target cancelled before start.", CancellationToken.None));

            var completed = await repository.GetAsync(job.Id, CancellationToken.None);
            Assert.NotNull(completed);
            Assert.Equal(ManualJobState.Incomplete, completed.State);
            Assert.NotNull(completed.FinishedUtc);
            Assert.Equal(ManualJobState.Done, completed.Targets.Single(x => x.Hostname == "PC-MIXED-01").State);
            Assert.Equal(ManualJobState.Cancelled, completed.Targets.Single(x => x.Hostname == "PC-MIXED-02").State);

            var audit = await new SqliteAuditReadRepository(path).GetRecentAsync(
                20, "DOMAIN\\\\worker", "Manual job incomplete", CancellationToken.None);
            Assert.Contains(audit, entry => entry.Outcome.Contains(job.Id));

            var reusable = await repository.CreateAsync(ManualJobType.OfflineScan, "DOMAIN\\\\operator",
                [("PC-MIXED-01", Guid.NewGuid().ToString("D")),
                 ("PC-MIXED-02", Guid.NewGuid().ToString("D"))], CancellationToken.None);
            Assert.Equal(ManualJobState.Queued, reusable.State);
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public async Task Failed_target_after_stop_request_keeps_parent_failed_when_other_targets_cancel()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            var job = await repository.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\\\operator",
                [("PC-STOP-FAIL-01", Guid.NewGuid().ToString("D")),
                 ("PC-STOP-FAIL-02", Guid.NewGuid().ToString("D"))], CancellationToken.None);

            Assert.True(await repository.TryTransitionAsync(job.Id, ManualJobState.Queued,
                ManualJobState.Running, "DOMAIN\\\\operator", "Worker started.", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-STOP-FAIL-01",
                ManualJobState.Queued, ManualJobState.Running, "DOMAIN\\\\worker", "Target started.", CancellationToken.None));
            Assert.True(await repository.TryTransitionAsync(job.Id, ManualJobState.Running,
                ManualJobState.StopRequested, "DOMAIN\\\\operator", "Stop requested.", CancellationToken.None));

            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-STOP-FAIL-02",
                ManualJobState.Queued, ManualJobState.Cancelled, "DOMAIN\\\\worker", "Target never started.", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-STOP-FAIL-01",
                ManualJobState.Running, ManualJobState.StopRequested, "DOMAIN\\\\worker", "Stop acknowledged.", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-STOP-FAIL-01",
                ManualJobState.StopRequested, ManualJobState.Failed, "DOMAIN\\\\worker", "Safe stop reported failure.", CancellationToken.None));

            var completed = await repository.GetAsync(job.Id, CancellationToken.None);
            Assert.NotNull(completed);
            Assert.Equal(ManualJobState.Failed, completed.State);
            Assert.NotNull(completed.FinishedUtc);
            Assert.Equal(ManualJobState.Failed, completed.Targets.Single(x => x.Hostname == "PC-STOP-FAIL-01").State);
            Assert.Equal(ManualJobState.Cancelled, completed.Targets.Single(x => x.Hostname == "PC-STOP-FAIL-02").State);

            var audit = await new SqliteAuditReadRepository(path).GetRecentAsync(
                20, "DOMAIN\\\\worker", "Manual job failed", CancellationToken.None);
            Assert.Contains(audit, entry => entry.Outcome.Contains(job.Id) && entry.Outcome.Contains("new state Failed"));

            var reusable = await repository.CreateAsync(ManualJobType.OfflineScan, "DOMAIN\\\\operator",
                [("PC-STOP-FAIL-01", Guid.NewGuid().ToString("D")),
                 ("PC-STOP-FAIL-02", Guid.NewGuid().ToString("D"))], CancellationToken.None);
            Assert.Equal(ManualJobState.Queued, reusable.State);
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public async Task Parent_cannot_be_marked_cancelled_while_any_started_target_is_active()
    {
        var path = NewDatabasePath();
        try
        {
            var repository = new SqliteManualJobRepository(path);
            var job = await repository.CreateAsync(ManualJobType.OnlineScan, "DOMAIN\\operator",
                [("PC-STOP-GUARD-01", Guid.NewGuid().ToString("D")),
                 ("PC-STOP-GUARD-02", Guid.NewGuid().ToString("D"))], CancellationToken.None);

            Assert.True(await repository.TryTransitionAsync(job.Id, ManualJobState.Queued,
                ManualJobState.Running, "DOMAIN\\operator", "Worker started.", CancellationToken.None));
            Assert.True(await repository.TryTransitionTargetAsync(job.Id, "PC-STOP-GUARD-01",
                ManualJobState.Queued, ManualJobState.Running, "DOMAIN\\worker",
                "Target started.", CancellationToken.None));
            Assert.True(await repository.TryTransitionAsync(job.Id, ManualJobState.Running,
                ManualJobState.StopRequested, "DOMAIN\\operator", "Stop requested.", CancellationToken.None));

            Assert.False(await repository.TryTransitionAsync(job.Id, ManualJobState.StopRequested,
                ManualJobState.Cancelled, "DOMAIN\\operator",
                "Must wait for target-level safe cancellation.", CancellationToken.None));

            var persisted = await repository.GetAsync(job.Id, CancellationToken.None);
            Assert.NotNull(persisted);
            Assert.Equal(ManualJobState.StopRequested, persisted.State);
            Assert.Equal(ManualJobState.Running,
                persisted.Targets.Single(target => target.Hostname == "PC-STOP-GUARD-01").State);
            Assert.Equal(ManualJobState.Queued,
                persisted.Targets.Single(target => target.Hostname == "PC-STOP-GUARD-02").State);

            await Assert.ThrowsAsync<InvalidOperationException>(() => repository.CreateAsync(
                ManualJobType.OfflineScan, "DOMAIN\\operator",
                [("PC-STOP-GUARD-01", Guid.NewGuid().ToString("D"))], CancellationToken.None));
        }
        finally { TryDelete(path); }
    }

    private static string NewDatabasePath() =>
        Path.Combine(Path.GetTempPath(), $"patchbolt-jobs-{Guid.NewGuid():N}.db");

    private static void TryDelete(string path)
    {
        foreach (var suffix in new[] { "", "-wal", "-shm" })
            try { if (File.Exists(path + suffix)) File.Delete(path + suffix); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
    }
}
