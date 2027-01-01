using Microsoft.Data.Sqlite;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class EndpointScanResultPersistenceTests
{
    [Fact]
    public async Task Successful_result_is_bound_to_verified_identity_and_active_catalogue_atomically()
    {
        var path = NewDatabasePath();
        try
        {
            var ids = await SeedRunningScanAsync(path);
            var repository = new SqliteEndpointScanResultRepository(path);
            var result = CreateResult();

            var resultId = await repository.PersistSuccessfulAsync(
                ids.JobId, "PC-SCAN-01", ids.AdGuid, ids.BaselineId,
                new EndpointIdentityAssessment(EndpointIdentityDecision.Verified, "Verified baseline match."),
                ids.SnapshotId, ids.SyncRunId, result, "DOMAIN\\worker", CancellationToken.None);

            await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path }.ToString());
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = """
                SELECT
                    (SELECT COUNT(*) FROM endpoint_scan_results WHERE id = $result),
                    (SELECT state FROM manual_job_targets WHERE job_id = $job AND hostname = 'PC-SCAN-01'),
                    (SELECT state FROM manual_jobs WHERE id = $job),
                    (SELECT last_scan_utc FROM devices WHERE hostname = 'PC-SCAN-01');
                """;
            command.Parameters.AddWithValue("$result", resultId);
            command.Parameters.AddWithValue("$job", ids.JobId);
            await using var reader = await command.ExecuteReaderAsync();
            Assert.True(await reader.ReadAsync());
            Assert.Equal(1, reader.GetInt32(0));
            Assert.Equal("Done", reader.GetString(1));
            Assert.Equal("Done", reader.GetString(2));
            Assert.Equal(result.CollectedUtc.ToString("O"), reader.GetString(3));

            var deviceRead = new SqliteDeviceReadRepository(path);
            var scanned = Assert.Single(await deviceRead.GetDevicesAsync(new DeviceFilter(Build: "26100"), CancellationToken.None));
            Assert.Equal("Microsoft Windows 11 Enterprise", scanned.ScanOperatingSystem);
            Assert.Equal("Enterprise", scanned.ScanEdition);
            Assert.Equal("26100", scanned.ScanBuild);
            Assert.Equal("Online", scanned.ScanMode);
            Assert.False(scanned.ScanPendingReboot);
            Assert.Equal(1, scanned.ScanMissingUpdateCount);
            Assert.Equal("Windows 10 Pro", scanned.OperatingSystem);

            var dashboard = new DashboardService(deviceRead, new SqliteLifecycleCatalogStore(path));
            var assessed = Assert.Single(await dashboard.GetDevicesAsync(new DeviceFilter(), CancellationToken.None));
            Assert.Equal("Supported", assessed.LifecycleStatus);
            Assert.Contains("endpoint scan", assessed.LifecycleEvidence, StringComparison.OrdinalIgnoreCase);

            var csv = System.Text.Encoding.UTF8.GetString(InventoryCsvFormatter.Format([assessed]));
            Assert.Contains("ScanVerifiedOperatingSystem", csv);
            Assert.Contains("Microsoft Windows 11 Enterprise", csv);
            Assert.Contains("Windows 10 Pro", csv);

            var report = await new SqliteEndpointScanResultReadRepository(path)
                .GetLatestAsync("PC-SCAN-01", CancellationToken.None);
            Assert.NotNull(report);
            Assert.Equal(resultId, report.Id);
            Assert.Equal(ids.SnapshotId, report.LifecycleSnapshotId);
            Assert.Equal(new string('a', 64), report.LifecycleSnapshotSha256);
            var persistedUpdate = Assert.Single(report.Result.Updates);
            Assert.Equal("KB5030001", persistedUpdate.KnowledgeBase);
            Assert.Equal("12345678-1234-1234-1234-123456789abc", persistedUpdate.UpdateId);
            Assert.Equal(3, persistedUpdate.RevisionNumber);
        }
        finally { TryDelete(path); }
    }

    [Fact]
    public async Task Stale_catalogue_or_unverified_identity_cannot_persist_a_result()
    {
        var path = NewDatabasePath();
        try
        {
            var ids = await SeedRunningScanAsync(path);
            var repository = new SqliteEndpointScanResultRepository(path);
            await Assert.ThrowsAsync<InvalidOperationException>(() => repository.PersistSuccessfulAsync(
                ids.JobId, "PC-SCAN-01", ids.AdGuid, ids.BaselineId,
                new EndpointIdentityAssessment(EndpointIdentityDecision.Verified, "Verified."),
                "stale-snapshot", ids.SyncRunId, CreateResult(), "DOMAIN\\worker", CancellationToken.None));

            await Assert.ThrowsAsync<ArgumentException>(() => repository.PersistSuccessfulAsync(
                ids.JobId, "PC-SCAN-01", ids.AdGuid, ids.BaselineId,
                new EndpointIdentityAssessment(EndpointIdentityDecision.Mismatch, "Mismatch."),
                ids.SnapshotId, ids.SyncRunId, CreateResult(), "DOMAIN\\worker", CancellationToken.None));

            await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path }.ToString());
            await connection.OpenAsync();
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT COUNT(*) FROM endpoint_scan_results;";
            Assert.Equal(0L, (long)(await command.ExecuteScalarAsync())!);
        }
        finally { TryDelete(path); }
    }

    private static async Task<(string JobId, string AdGuid, long BaselineId, string SnapshotId, string SyncRunId)> SeedRunningScanAsync(string path)
    {
        SqliteSchemaInitializer.Initialize(path);
        var jobId = Guid.NewGuid().ToString("N");
        var adGuid = Guid.NewGuid().ToString("D");
        var snapshotId = Guid.NewGuid().ToString("N");
        var syncRunId = Guid.NewGuid().ToString("N");
        var baselineId = 0L;
        var now = DateTimeOffset.UtcNow.ToString("O");

        await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path }.ToString());
        await connection.OpenAsync();
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO devices(hostname, operating_system, object_guid, identity_status)
            VALUES ('PC-SCAN-01', 'Windows 10 Pro', $guid, 'AD identity matched');

            INSERT INTO manual_jobs(id, job_type, state, requested_by, created_utc, started_utc, correlation_id)
            VALUES ($job, 'OnlineScan', 'Running', 'DOMAIN\\operator', $now, $now, $correlation);

            INSERT INTO manual_job_targets(job_id, hostname, ad_object_guid, state, created_utc, started_utc)
            VALUES ($job, 'PC-SCAN-01', $guid, 'Running', $now, $now);

            INSERT INTO endpoint_identity_baselines
                (hostname, ad_object_guid, hardware_uuid, machine_guid, approved_by, approved_utc, lifecycle_state)
            VALUES ('PC-SCAN-01', $guid, '12345678-1234-1234-1234-123456789abc', NULL,
                    'DOMAIN\\approver', $now, 'Current');

            INSERT INTO lifecycle_catalog_snapshots
                (id, source_url, retrieved_utc, sha256, record_count, windows_record_count)
            VALUES ($snapshot, 'https://download.microsoft.com/catalog.xlsx', $now, $hash, 1, 1);

            INSERT INTO lifecycle_sync_runs
                (id, started_utc, completed_utc, outcome, source_url, sha256,
                 record_count, windows_record_count, snapshot_id, message)
            VALUES ($run, $now, $now, 'Succeeded', 'https://download.microsoft.com/catalog.xlsx',
                    $hash, 1, 1, $snapshot, 'Validated test snapshot');

            INSERT INTO lifecycle_catalog_records
                (snapshot_id, source_row, product_name, edition, release, support_policy,
                 mainstream_end_date, extended_end_date)
            VALUES ($snapshot, 2, 'Windows 11', 'Enterprise', '24H2', 'Fixed',
                    '2026-10-13', '2027-10-12');

            UPDATE lifecycle_catalog_state SET active_snapshot_id = $snapshot WHERE id = 1;
            SELECT last_insert_rowid();
            """;
        command.Parameters.AddWithValue("$guid", adGuid);
        command.Parameters.AddWithValue("$job", jobId);
        command.Parameters.AddWithValue("$now", now);
        command.Parameters.AddWithValue("$correlation", Guid.NewGuid().ToString("D"));
        command.Parameters.AddWithValue("$snapshot", snapshotId);
        command.Parameters.AddWithValue("$run", syncRunId);
        command.Parameters.AddWithValue("$hash", new string('a', 64));
        baselineId = Convert.ToInt64(await command.ExecuteScalarAsync());
        // last_insert_rowid() follows the final INSERT (catalogue snapshot), so fetch the baseline by hostname.
        await using var baseline = connection.CreateCommand();
        baseline.CommandText = "SELECT id FROM endpoint_identity_baselines WHERE hostname = 'PC-SCAN-01';";
        baselineId = Convert.ToInt64(await baseline.ExecuteScalarAsync());
        return (jobId, adGuid, baselineId, snapshotId, syncRunId);
    }

    private static EndpointScanResult CreateResult() => new(
        "PC-SCAN-01", "example.test", "Microsoft Windows 11 Enterprise", "Enterprise",
        "10.0.26100", "26100", "x64", "Online", DateTimeOffset.UtcNow,
        false, "10.20.1.15", "10.20.1.0/24", "EXAMPLE\\alice",
        [new EndpointScanUpdate("KB5030001", "Security Update", "Important",
            "12345678-1234-1234-1234-123456789abc", 3)], null);

    private static string NewDatabasePath() =>
        Path.Combine(Path.GetTempPath(), $"patchbolt-scan-result-{Guid.NewGuid():N}.db");

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (IOException) { }
        try { File.Delete(path + "-shm"); } catch (IOException) { }
        try { File.Delete(path + "-wal"); } catch (IOException) { }
    }
}
