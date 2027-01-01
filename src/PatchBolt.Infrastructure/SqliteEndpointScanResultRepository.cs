using System.Text.Json;
using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

/// <summary>
/// Persists a successful scan only when the job target, current AD identity,
/// approved endpoint baseline and active lifecycle snapshot still match.
/// The caller must obtain the Verified assessment from the identity verification workflow.
/// </summary>
public sealed class SqliteEndpointScanResultRepository
{
    private readonly string _connectionString;

    public SqliteEndpointScanResultRepository(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(databasePath))!);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            ForeignKeys = true,
            DefaultTimeout = 10
        }.ToString();
        SqliteSchemaInitializer.Initialize(databasePath);
    }

    public async Task<string> PersistSuccessfulAsync(
        string jobId,
        string hostname,
        string adObjectGuid,
        long identityBaselineId,
        EndpointIdentityAssessment identityAssessment,
        string lifecycleSnapshotId,
        string lifecycleSyncRunId,
        EndpointScanResult result,
        string actor,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(identityAssessment);
        ArgumentNullException.ThrowIfNull(result);
        if (!Guid.TryParseExact(jobId, "N", out _) ||
            !ActiveDirectoryComputerRules.IsValidComputerName(hostname) ||
            !Guid.TryParse(adObjectGuid, out var parsedAdGuid) ||
            identityBaselineId <= 0 ||
            identityAssessment.Decision != EndpointIdentityDecision.Verified ||
            string.IsNullOrWhiteSpace(lifecycleSnapshotId) || lifecycleSnapshotId.Length > 64 ||
            string.IsNullOrWhiteSpace(lifecycleSyncRunId) || lifecycleSyncRunId.Length > 64 ||
            string.IsNullOrWhiteSpace(actor) || actor.Length > 256)
            throw new ArgumentException("A valid job, verified endpoint identity, active lifecycle snapshot and actor are required.");

        var canonicalGuid = parsedAdGuid.ToString("D");
        if (!string.Equals(result.ComputerName, hostname, StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("Scan result hostname does not match the job target.");

        var resultJson = JsonSerializer.Serialize(result);
        if (resultJson.Length > 1024 * 1024)
            throw new InvalidOperationException("Serialized scan result exceeds the storage limit.");

        var id = Guid.NewGuid().ToString("N");
        var now = DateTimeOffset.UtcNow;
        if (result.CollectedUtc < now.AddMinutes(-30) || result.CollectedUtc > now.AddMinutes(2))
            throw new InvalidOperationException("Scan result timestamp is stale or too far in the future.");

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);

        // Recheck every persisted identity and execution boundary under the same write lock.
        await using (var ownership = connection.CreateCommand())
        {
            ownership.Transaction = transaction;
            ownership.CommandText = """
                SELECT COUNT(*)
                FROM manual_jobs job
                JOIN manual_job_targets target ON target.job_id = job.id
                JOIN devices device ON device.hostname = target.hostname COLLATE NOCASE
                JOIN endpoint_identity_baselines baseline
                  ON baseline.id = $baseline
                 AND baseline.hostname = target.hostname COLLATE NOCASE
                 AND baseline.ad_object_guid = target.ad_object_guid
                 AND baseline.lifecycle_state = 'Current'
                WHERE job.id = $job
                  AND job.job_type IN ('OnlineScan', 'OfflineScan')
                  AND job.state = 'Running'
                  AND target.hostname = $hostname COLLATE NOCASE
                  AND target.ad_object_guid = $guid
                  AND target.state = 'Running'
                  AND device.hostname = target.hostname COLLATE NOCASE
                  AND device.object_guid = target.ad_object_guid
                  AND device.identity_status = 'AD identity matched';
                """;
            ownership.Parameters.AddWithValue("$baseline", identityBaselineId);
            ownership.Parameters.AddWithValue("$job", jobId);
            ownership.Parameters.AddWithValue("$hostname", hostname);
            ownership.Parameters.AddWithValue("$guid", canonicalGuid);
            if (Convert.ToInt32(await ownership.ExecuteScalarAsync(cancellationToken),
                    System.Globalization.CultureInfo.InvariantCulture) != 1)
                throw new InvalidOperationException("The running job target, current AD identity or approved endpoint baseline no longer matches.");
        }

        await using (var catalogue = connection.CreateCommand())
        {
            catalogue.Transaction = transaction;
            catalogue.CommandText = """
                SELECT COUNT(*)
                FROM lifecycle_catalog_state state
                JOIN lifecycle_sync_runs run ON run.snapshot_id = state.active_snapshot_id
                WHERE state.id = 1 AND state.active_snapshot_id = $snapshot
                  AND run.id = $run AND run.outcome = 'Succeeded';
                """;
            catalogue.Parameters.AddWithValue("$snapshot", lifecycleSnapshotId);
            catalogue.Parameters.AddWithValue("$run", lifecycleSyncRunId);
            if (Convert.ToInt32(await catalogue.ExecuteScalarAsync(cancellationToken),
                    System.Globalization.CultureInfo.InvariantCulture) != 1)
                throw new InvalidOperationException("The lifecycle catalogue snapshot is no longer active. Refresh the catalogue and rerun the scan.");
        }

        var lifecycleRecords = new List<LifecycleCatalogEntry>();
        await using (var records = connection.CreateCommand())
        {
            records.Transaction = transaction;
            records.CommandText = """
                SELECT product_name, edition, release, support_policy,
                       mainstream_end_date, extended_end_date, retirement_date, release_end_date
                FROM lifecycle_catalog_records
                WHERE snapshot_id = $snapshot
                ORDER BY source_row;
                """;
            records.Parameters.AddWithValue("$snapshot", lifecycleSnapshotId);
            await using var reader = await records.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
            {
                lifecycleRecords.Add(new LifecycleCatalogEntry(
                    reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
                    ReadDate(reader, 4), ReadDate(reader, 5), ReadDate(reader, 6), ReadDate(reader, 7)));
            }
        }

        var lifecycleAssessment = LifecycleCatalogAssessmentRules.Assess(
            result.OperatingSystem, result.Build, lifecycleRecords, DateOnly.FromDateTime(now.UtcDateTime))
            ?? throw new InvalidOperationException("The endpoint OS is outside the supported lifecycle catalogue assessment scope.");

        await using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO endpoint_scan_results
                    (id, job_id, hostname, ad_object_guid, identity_baseline_id,
                     lifecycle_snapshot_id, scan_mode, collected_utc, persisted_utc,
                     lifecycle_status, lifecycle_support_end_date, lifecycle_message, result_json)
                VALUES
                    ($id, $job, $hostname, $guid, $baseline, $snapshot, $mode,
                     $collected, $persisted, $status, $end, $message, $json);
                """;
            insert.Parameters.AddWithValue("$id", id);
            insert.Parameters.AddWithValue("$job", jobId);
            insert.Parameters.AddWithValue("$hostname", hostname);
            insert.Parameters.AddWithValue("$guid", canonicalGuid);
            insert.Parameters.AddWithValue("$baseline", identityBaselineId);
            insert.Parameters.AddWithValue("$snapshot", lifecycleSnapshotId);
            insert.Parameters.AddWithValue("$mode", result.ScanMode);
            insert.Parameters.AddWithValue("$collected", result.CollectedUtc.ToString("O"));
            insert.Parameters.AddWithValue("$persisted", now.ToString("O"));
            insert.Parameters.AddWithValue("$status", lifecycleAssessment.Status.ToString());
            insert.Parameters.AddWithValue("$end", lifecycleAssessment.SupportEndDate?.ToString("yyyy-MM-dd") ?? (object)DBNull.Value);
            insert.Parameters.AddWithValue("$message", Limit(lifecycleAssessment.Message, 2000));
            insert.Parameters.AddWithValue("$json", resultJson);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }

        await using (var inventory = connection.CreateCommand())
        {
            inventory.Transaction = transaction;
            inventory.CommandText = """
                UPDATE devices SET last_scan_utc = $collected
                WHERE hostname = $hostname COLLATE NOCASE AND object_guid = $guid
                  AND (last_scan_utc IS NULL OR datetime(last_scan_utc) <= datetime($collected));
                """;
            inventory.Parameters.AddWithValue("$collected", result.CollectedUtc.ToString("O"));
            inventory.Parameters.AddWithValue("$hostname", hostname);
            inventory.Parameters.AddWithValue("$guid", canonicalGuid);
            if (await inventory.ExecuteNonQueryAsync(cancellationToken) != 1)
                throw new InvalidOperationException("Inventory identity changed while recording the scan timestamp.");
        }

        await using (var target = connection.CreateCommand())
        {
            target.Transaction = transaction;
            target.CommandText = """
                UPDATE manual_job_targets
                SET state = 'Done', finished_utc = $now,
                    progress_percent = 100, progress_message = 'Scan result persisted and lifecycle assessed.',
                    outcome = 'Successful scan result persisted.'
                WHERE job_id = $job AND hostname = $hostname COLLATE NOCASE
                  AND ad_object_guid = $guid AND state = 'Running';
                """;
            target.Parameters.AddWithValue("$now", now.ToString("O"));
            target.Parameters.AddWithValue("$job", jobId);
            target.Parameters.AddWithValue("$hostname", hostname);
            target.Parameters.AddWithValue("$guid", canonicalGuid);
            if (await target.ExecuteNonQueryAsync(cancellationToken) != 1)
                throw new InvalidOperationException("Job target changed while persisting the scan result.");
        }

        await using (var remaining = connection.CreateCommand())
        {
            remaining.Transaction = transaction;
            remaining.CommandText = """
                SELECT COUNT(*) FROM manual_job_targets
                WHERE job_id = $job AND state IN ('Queued', 'Running', 'StopRequested');
                """;
            remaining.Parameters.AddWithValue("$job", jobId);
            if (Convert.ToInt32(await remaining.ExecuteScalarAsync(cancellationToken),
                    System.Globalization.CultureInfo.InvariantCulture) == 0)
            {
                await using var finish = connection.CreateCommand();
                finish.Transaction = transaction;
                finish.CommandText = """
                    UPDATE manual_jobs
                    SET state = CASE
                            WHEN NOT EXISTS (SELECT 1 FROM manual_job_targets WHERE job_id = $job AND state <> 'Done')
                                THEN 'Done'
                            WHEN EXISTS (SELECT 1 FROM manual_job_targets WHERE job_id = $job AND state = 'Failed')
                                THEN 'Failed'
                            ELSE 'Incomplete' END,
                        finished_utc = $now,
                        outcome = 'All endpoint targets reached terminal states.'
                    WHERE id = $job AND state = 'Running';
                    """;
                finish.Parameters.AddWithValue("$job", jobId);
                finish.Parameters.AddWithValue("$now", now.ToString("O"));
                await finish.ExecuteNonQueryAsync(cancellationToken);
            }
        }

        await SqliteAuditTransactionWriter.InsertAsync(
            connection, transaction, actor, "Endpoint scan result persisted",
            $"Job {jobId}; target {hostname}; result {id}; lifecycle {lifecycleAssessment.Status}; catalogue snapshot {lifecycleSnapshotId}.",
            now, cancellationToken, $"endpoint:{hostname}");

        await transaction.CommitAsync(cancellationToken);
        return id;
    }

    private static DateOnly? ReadDate(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null : DateOnly.ParseExact(
            reader.GetString(ordinal), "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture);

    private static string Limit(string value, int maximum) =>
        string.IsNullOrEmpty(value) ? "" : value.Length <= maximum ? value : value[..maximum];
}
