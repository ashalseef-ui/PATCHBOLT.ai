using Microsoft.Data.Sqlite;
using System.Text.RegularExpressions;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

public sealed class SqliteManualJobRepository : IManualJobRepository
{
    private readonly string _connectionString;

    public SqliteManualJobRepository(string databasePath)
    {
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

    public Task<ManualJob> CreateAsync(
        ManualJobType type, string requestedBy,
        IReadOnlyList<(string Hostname, string AdObjectGuid)> targets,
        CancellationToken cancellationToken) =>
        CreateCoreAsync(type, requestedBy, targets, false, cancellationToken);

    public Task<ManualJob> CreateForCurrentInventoryAsync(
        ManualJobType type, string requestedBy,
        IReadOnlyList<(string Hostname, string AdObjectGuid)> targets,
        CancellationToken cancellationToken) =>
        CreateCoreAsync(type, requestedBy, targets, true, cancellationToken);

    private async Task<ManualJob> CreateCoreAsync(
        ManualJobType type, string requestedBy,
        IReadOnlyList<(string Hostname, string AdObjectGuid)> targets,
        bool requireCurrentInventory,
        CancellationToken cancellationToken)
    {
        if (!Enum.IsDefined(type))
            throw new ArgumentOutOfRangeException(nameof(type));
        if (string.IsNullOrWhiteSpace(requestedBy) || requestedBy.Length > 256)
            throw new ArgumentException("A valid requesting identity is required.", nameof(requestedBy));
        ArgumentNullException.ThrowIfNull(targets);
        if (targets.Count is < 1 or > 5000)
            throw new ArgumentException("A manual job must contain between 1 and 5,000 endpoints.", nameof(targets));

        var normalized = new List<(string Hostname, string AdGuid)>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var target in targets)
        {
            if (!ActiveDirectoryComputerRules.IsValidComputerName(target.Hostname) ||
                !Guid.TryParse(target.AdObjectGuid, out var guid) ||
                !seen.Add(target.Hostname))
                throw new ArgumentException("Job targets must have unique valid hostnames and valid AD object GUIDs.", nameof(targets));
            normalized.Add((target.Hostname, guid.ToString("D")));
        }

        var id = Guid.NewGuid().ToString("N");
        var correlationId = Guid.NewGuid().ToString("D");
        var now = DateTimeOffset.UtcNow;
        var timestamp = now.ToString("O");

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);
        try
        {
            if (requireCurrentInventory)
            {
                foreach (var target in normalized)
                {
                    await using var identity = connection.CreateCommand();
                    identity.Transaction = transaction;
                    identity.CommandText = """
                        SELECT object_guid, identity_status
                        FROM devices
                        WHERE hostname = $hostname COLLATE NOCASE;
                        """;
                    identity.Parameters.AddWithValue("$hostname", target.Hostname);
                    await using var reader = await identity.ExecuteReaderAsync(cancellationToken);
                    var matches = await reader.ReadAsync(cancellationToken) &&
                        Guid.TryParse(reader.GetString(0), out var currentGuid) &&
                        Guid.TryParse(target.AdGuid, out var expectedGuid) &&
                        currentGuid == expectedGuid &&
                        string.Equals(reader.GetString(1), "AD identity matched", StringComparison.Ordinal);
                    await reader.DisposeAsync();
                    if (!matches)
                        throw new InvalidOperationException(
                            $"Endpoint {target.Hostname} no longer matches the expected AD inventory identity. Refresh inventory and retry.");
                }
            }

            await using (var job = connection.CreateCommand())
            {
                job.Transaction = transaction;
                job.CommandText = """
                    INSERT INTO manual_jobs
                        (id, job_type, state, requested_by, created_utc, correlation_id, outcome)
                    VALUES ($id, $type, 'Queued', $actor, $created, $correlation, '');
                    """;
                job.Parameters.AddWithValue("$id", id);
                job.Parameters.AddWithValue("$type", type.ToString());
                job.Parameters.AddWithValue("$actor", requestedBy);
                job.Parameters.AddWithValue("$created", timestamp);
                job.Parameters.AddWithValue("$correlation", correlationId);
                await job.ExecuteNonQueryAsync(cancellationToken);
            }

            foreach (var target in normalized)
            {
                await using var command = connection.CreateCommand();
                command.Transaction = transaction;
                command.CommandText = """
                    INSERT INTO manual_job_targets
                        (job_id, hostname, ad_object_guid, state, created_utc)
                    VALUES ($job, $hostname, $guid, 'Queued', $created);
                    """;
                command.Parameters.AddWithValue("$job", id);
                command.Parameters.AddWithValue("$hostname", target.Hostname);
                command.Parameters.AddWithValue("$guid", target.AdGuid);
                command.Parameters.AddWithValue("$created", timestamp);
                await command.ExecuteNonQueryAsync(cancellationToken);
            }

            await SqliteAuditTransactionWriter.InsertAsync(
                connection, transaction, requestedBy, "Manual scan job queued",
                $"Job {id}; type {type}; targets {normalized.Count}. Queue record only; no endpoint contacted.",
                now, cancellationToken, $"manual-job:{id}");

            await transaction.CommitAsync(cancellationToken);
        }
        catch (SqliteException exception) when (exception.SqliteErrorCode == 19)
        {
            await transaction.RollbackAsync(CancellationToken.None);
            throw new InvalidOperationException(
                "One or more endpoints already belong to an active PatchBolt job. No partial job was created.", exception);
        }

        var targetRecords = normalized.Select(target =>
            new ManualJobTarget(target.Hostname, target.AdGuid, ManualJobState.Queued, now, null, null, 0, "", "")).ToArray();
        return new ManualJob(id, type, ManualJobState.Queued, requestedBy, now, null, null,
            correlationId, "", targetRecords);
    }

    public async Task<ManualJob?> GetAsync(string id, CancellationToken cancellationToken)
    {
        if (!Guid.TryParseExact(id, "N", out _))
            return null;

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        ManualJob? job;
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                SELECT id, job_type, state, requested_by, created_utc, started_utc,
                       finished_utc, correlation_id, outcome
                FROM manual_jobs WHERE id = $id;
                """;
            command.Parameters.AddWithValue("$id", id);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
                return null;
            job = new ManualJob(
                reader.GetString(0),
                Enum.Parse<ManualJobType>(reader.GetString(1)),
                Enum.Parse<ManualJobState>(reader.GetString(2)),
                reader.GetString(3),
                DateTimeOffset.Parse(reader.GetString(4), System.Globalization.CultureInfo.InvariantCulture),
                reader.IsDBNull(5) ? null : DateTimeOffset.Parse(reader.GetString(5), System.Globalization.CultureInfo.InvariantCulture),
                reader.IsDBNull(6) ? null : DateTimeOffset.Parse(reader.GetString(6), System.Globalization.CultureInfo.InvariantCulture),
                reader.GetString(7),
                reader.GetString(8),
                []);
        }

        var targets = new List<ManualJobTarget>();
        await using (var command = connection.CreateCommand())
        {
            command.CommandText = """
                SELECT hostname, ad_object_guid, state, created_utc, started_utc, finished_utc, progress_percent, progress_message, outcome
                FROM manual_job_targets WHERE job_id = $id
                ORDER BY hostname COLLATE NOCASE;
                """;
            command.Parameters.AddWithValue("$id", id);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
                targets.Add(new ManualJobTarget(
                    reader.GetString(0), reader.GetString(1), Enum.Parse<ManualJobState>(reader.GetString(2)),
                    DateTimeOffset.Parse(reader.GetString(3), System.Globalization.CultureInfo.InvariantCulture),
                    reader.IsDBNull(4) ? null : DateTimeOffset.Parse(reader.GetString(4), System.Globalization.CultureInfo.InvariantCulture),
                    reader.IsDBNull(5) ? null : DateTimeOffset.Parse(reader.GetString(5), System.Globalization.CultureInfo.InvariantCulture),
                    reader.GetInt32(6), reader.GetString(7), reader.GetString(8)));
        }

        return job with { Targets = targets };
    }

    public async Task<IReadOnlyList<ManualJob>> GetRecentAsync(
        int take, string? requestedBy, CancellationToken cancellationToken)
    {
        take = Math.Clamp(take, 1, 100);
        if (requestedBy?.Length > 256)
            throw new ArgumentException("Requesting identity is too long.", nameof(requestedBy));

        var ids = new List<string>();
        await using (var connection = new SqliteConnection(_connectionString))
        {
            await connection.OpenAsync(cancellationToken);
            await using var command = connection.CreateCommand();
            command.CommandText = requestedBy is null
                ? "SELECT id FROM manual_jobs ORDER BY created_utc DESC LIMIT $take;"
                : "SELECT id FROM manual_jobs WHERE requested_by = $actor COLLATE NOCASE ORDER BY created_utc DESC LIMIT $take;";
            command.Parameters.AddWithValue("$take", take);
            if (requestedBy is not null)
                command.Parameters.AddWithValue("$actor", requestedBy);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
                ids.Add(reader.GetString(0));
        }

        var jobs = new List<ManualJob>(ids.Count);
        foreach (var id in ids)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var job = await GetAsync(id, cancellationToken);
            if (job is not null)
                jobs.Add(job);
        }
        return jobs;
    }

    public async Task<IReadOnlyList<ManualJob>> SearchAsync(
        ManualJobAdminFilter filter, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(filter);
        if (filter.Take is < 1 or > 101 || filter.Skip is < 0 or > 100000)
            throw new ArgumentOutOfRangeException(nameof(filter), "Job result limit must be between 1 and 101 (100 results plus one lookahead).");
        if (filter.Type is { } type && !Enum.IsDefined(type))
            throw new ArgumentOutOfRangeException(nameof(filter), "Job type is invalid.");
        if (filter.State is { } state && !Enum.IsDefined(state))
            throw new ArgumentOutOfRangeException(nameof(filter), "Job state is invalid.");
        if (filter.CreatedFromUtc is { } from && filter.CreatedBeforeUtc is { } before && from >= before)
            throw new ArgumentException("The start of the date range must be earlier than its exclusive end.", nameof(filter));
        if (filter.Actor?.Length > 256 || filter.Target?.Length > 128 || filter.Search?.Length > 128)
            throw new ArgumentException("A job filter exceeds its maximum length.", nameof(filter));

        var ids = new List<string>();
        await using (var connection = new SqliteConnection(_connectionString))
        {
            await connection.OpenAsync(cancellationToken);
            await using var command = connection.CreateCommand();
            command.CommandText = """
                SELECT job.id
                FROM manual_jobs AS job
                WHERE ($type IS NULL OR job.job_type = $type)
                  AND ($state IS NULL OR job.state = $state)
                  AND ($from IS NULL OR job.created_utc >= $from)
                  AND ($before IS NULL OR job.created_utc < $before)
                  AND ($actor = '' OR instr(lower(job.requested_by), lower($actor)) > 0)
                  AND ($target = '' OR EXISTS (
                      SELECT 1 FROM manual_job_targets AS target
                      WHERE target.job_id = job.id
                        AND instr(lower(target.hostname), lower($target)) > 0))
                  AND ($search = '' OR instr(lower(job.id), lower($search)) > 0 OR EXISTS (
                      SELECT 1 FROM manual_job_targets AS target
                      WHERE target.job_id = job.id
                        AND instr(lower(target.hostname), lower($search)) > 0))
                ORDER BY job.created_utc DESC, job.id DESC
                LIMIT $take OFFSET $skip;
                """;
            command.Parameters.AddWithValue("$type", filter.Type is null ? DBNull.Value : filter.Type.Value.ToString());
            command.Parameters.AddWithValue("$state", filter.State is null ? DBNull.Value : filter.State.Value.ToString());
            command.Parameters.AddWithValue("$from", filter.CreatedFromUtc is null ? DBNull.Value : filter.CreatedFromUtc.Value.ToUniversalTime().ToString("O"));
            command.Parameters.AddWithValue("$before", filter.CreatedBeforeUtc is null ? DBNull.Value : filter.CreatedBeforeUtc.Value.ToUniversalTime().ToString("O"));
            command.Parameters.AddWithValue("$actor", filter.Actor ?? "");
            command.Parameters.AddWithValue("$target", filter.Target ?? "");
            command.Parameters.AddWithValue("$search", filter.Search ?? "");
            command.Parameters.AddWithValue("$take", filter.Take);
            command.Parameters.AddWithValue("$skip", filter.Skip);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            while (await reader.ReadAsync(cancellationToken))
                ids.Add(reader.GetString(0));
        }

        var jobs = new List<ManualJob>(ids.Count);
        foreach (var id in ids)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var job = await GetAsync(id, cancellationToken);
            if (job is not null)
                jobs.Add(job);
        }
        return jobs;
    }

    public Task<bool> TryTransitionAsync(
        string id, ManualJobState expectedState, ManualJobState nextState,
        string outcome, CancellationToken cancellationToken) =>
        TryTransitionAsync(id, expectedState, nextState, "PatchBolt", outcome, cancellationToken);

    public async Task<bool> TryTransitionAsync(
        string id, ManualJobState expectedState, ManualJobState nextState,
        string actor, string outcome, CancellationToken cancellationToken)
    {
        outcome = SanitizeJobText(outcome);
        if (string.IsNullOrWhiteSpace(actor) || actor.Length > 256 ||
            !Guid.TryParseExact(id, "N", out _) ||
            !ManualJobStateRules.CanTransition(expectedState, nextState))
            return false;

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);

        string? current;
        await using (var read = connection.CreateCommand())
        {
            read.Transaction = transaction;
            read.CommandText = "SELECT state FROM manual_jobs WHERE id = $id;";
            read.Parameters.AddWithValue("$id", id);
            current = Convert.ToString(await read.ExecuteScalarAsync(cancellationToken));
        }

        if (!string.Equals(current, expectedState.ToString(), StringComparison.Ordinal))
        {
            await transaction.RollbackAsync(cancellationToken);
            return false;
        }

        // A job may be marked Done only after every endpoint has independently
        // reached Done. Never convert queued or unfinished targets into success.
        if (nextState == ManualJobState.Done)
        {
            await using var unfinished = connection.CreateCommand();
            unfinished.Transaction = transaction;
            unfinished.CommandText = """
                SELECT COUNT(*)
                FROM manual_job_targets
                WHERE job_id = $id AND state <> 'Done';
                """;
            unfinished.Parameters.AddWithValue("$id", id);
            var unfinishedCount = Convert.ToInt64(await unfinished.ExecuteScalarAsync(cancellationToken));
            if (unfinishedCount != 0)
            {
                await transaction.RollbackAsync(CancellationToken.None);
                return false;
            }
        }

        var now = DateTimeOffset.UtcNow.ToString("O");
        var terminal = ManualJobStateRules.IsTerminal(nextState);
        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE manual_jobs
                SET state = $next,
                    started_utc = CASE WHEN $next = 'Running' AND started_utc IS NULL THEN $now ELSE started_utc END,
                    finished_utc = CASE WHEN $terminal = 1 THEN $now ELSE finished_utc END,
                    outcome = $outcome
                WHERE id = $id AND state = $expected;
                """;
            update.Parameters.AddWithValue("$next", nextState.ToString());
            update.Parameters.AddWithValue("$now", now);
            update.Parameters.AddWithValue("$terminal", terminal ? 1 : 0);
            update.Parameters.AddWithValue("$outcome", outcome is null ? "" : outcome.Length > 2000 ? outcome[..2000] : outcome);
            update.Parameters.AddWithValue("$id", id);
            update.Parameters.AddWithValue("$expected", expectedState.ToString());
            if (await update.ExecuteNonQueryAsync(cancellationToken) != 1)
            {
                await transaction.RollbackAsync(cancellationToken);
                return false;
            }
        }

        if (terminal)
        {
            var affectedTargets = new List<(string Hostname, ManualJobState PreviousState)>();
            await using (var readTargets = connection.CreateCommand())
            {
                readTargets.Transaction = transaction;
                readTargets.CommandText = """
                    SELECT hostname, state
                    FROM manual_job_targets
                    WHERE job_id = $id AND state IN ('Queued', 'Running', 'StopRequested');
                    """;
                readTargets.Parameters.AddWithValue("$id", id);
                await using var reader = await readTargets.ExecuteReaderAsync(cancellationToken);
                while (await reader.ReadAsync(cancellationToken))
                    affectedTargets.Add((reader.GetString(0), Enum.Parse<ManualJobState>(reader.GetString(1))));
            }

            // Only a queued job can bulk-cancel its untouched targets. Once a job
            // has started, each target must independently confirm its terminal
            // state; the final target transition will finalize the parent job.
            if (affectedTargets.Count > 0 &&
                (expectedState != ManualJobState.Queued ||
                 nextState != ManualJobState.Cancelled ||
                 affectedTargets.Any(target => target.PreviousState != ManualJobState.Queued)))
            {
                await transaction.RollbackAsync(CancellationToken.None);
                return false;
            }

            await using (var targets = connection.CreateCommand())
            {
                targets.Transaction = transaction;
                targets.CommandText = """
                    UPDATE manual_job_targets
                    SET state = $next,
                        finished_utc = $now,
                        outcome = $outcome
                    WHERE job_id = $id AND state IN ('Queued', 'Running', 'StopRequested');
                    """;
                targets.Parameters.AddWithValue("$next", nextState.ToString());
                targets.Parameters.AddWithValue("$now", now);
                targets.Parameters.AddWithValue("$outcome", outcome is null ? "" : outcome.Length > 2000 ? outcome[..2000] : outcome);
                targets.Parameters.AddWithValue("$id", id);
                await targets.ExecuteNonQueryAsync(cancellationToken);
            }

            foreach (var target in affectedTargets)
            {
                await SqliteAuditTransactionWriter.InsertAsync(
                    connection, transaction, actor, "Manual job target finalized",
                    $"Job {id}; target {target.Hostname}; previous state {target.PreviousState}; new state {nextState}. {outcome}",
                    DateTimeOffset.UtcNow, cancellationToken, $"manual-job:{id}");
            }
        }

        var action = nextState switch
        {
            ManualJobState.Cancelled => "Manual job cancelled",
            ManualJobState.StopRequested => "Manual job stop requested",
            ManualJobState.Running => "Manual job started",
            ManualJobState.Done => "Manual job completed",
            ManualJobState.Incomplete => "Manual job incomplete",
            ManualJobState.Failed => "Manual job failed",
            _ => "Manual job state changed"
        };
        await SqliteAuditTransactionWriter.InsertAsync(
            connection, transaction, actor, action,
            $"Job {id}; previous state {expectedState}; new state {nextState}. {outcome}",
            DateTimeOffset.UtcNow, cancellationToken, $"manual-job:{id}");

        await transaction.CommitAsync(cancellationToken);
        return true;
    }

    public async Task<bool> TryTransitionTargetAsync(
        string jobId, string hostname, ManualJobState expectedState, ManualJobState nextState,
        string actor, string outcome, CancellationToken cancellationToken)
    {
        outcome = SanitizeJobText(outcome);
        if (!Guid.TryParseExact(jobId, "N", out _) ||
            !ActiveDirectoryComputerRules.IsValidComputerName(hostname) ||
            string.IsNullOrWhiteSpace(actor) || actor.Length > 256 ||
            !ManualJobStateRules.CanTransition(expectedState, nextState))
            return false;

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);

        string? jobState;
        await using (var job = connection.CreateCommand())
        {
            job.Transaction = transaction;
            job.CommandText = "SELECT state FROM manual_jobs WHERE id = $id;";
            job.Parameters.AddWithValue("$id", jobId);
            jobState = Convert.ToString(await job.ExecuteScalarAsync(cancellationToken));
        }

        if (jobState is not ("Running" or "StopRequested"))
        {
            await transaction.RollbackAsync(cancellationToken);
            return false;
        }

        // After a parent stop request, never start a target that was still queued.
        // Queued targets may be safely cancelled; started targets must acknowledge
        // the stop request before reporting a terminal outcome.
        if (jobState == "StopRequested" &&
            !(expectedState == ManualJobState.Queued && nextState == ManualJobState.Cancelled) &&
            !(expectedState == ManualJobState.Running && nextState == ManualJobState.StopRequested) &&
            !(expectedState == ManualJobState.StopRequested && ManualJobStateRules.IsTerminal(nextState)))
        {
            await transaction.RollbackAsync(cancellationToken);
            return false;
        }

        var now = DateTimeOffset.UtcNow;
        await using (var update = connection.CreateCommand())
        {
            update.Transaction = transaction;
            update.CommandText = """
                UPDATE manual_job_targets
                SET state = $next,
                    started_utc = CASE WHEN $next = 'Running' AND started_utc IS NULL THEN $now ELSE started_utc END,
                    finished_utc = CASE WHEN $terminal = 1 THEN $now ELSE finished_utc END,
                    outcome = $outcome
                WHERE job_id = $job AND hostname = $hostname COLLATE NOCASE AND state = $expected;
                """;
            update.Parameters.AddWithValue("$next", nextState.ToString());
            update.Parameters.AddWithValue("$now", now.ToString("O"));
            update.Parameters.AddWithValue("$terminal", ManualJobStateRules.IsTerminal(nextState) ? 1 : 0);
            update.Parameters.AddWithValue("$outcome", string.IsNullOrEmpty(outcome) ? "" : outcome.Length > 2000 ? outcome[..2000] : outcome);
            update.Parameters.AddWithValue("$job", jobId);
            update.Parameters.AddWithValue("$hostname", hostname);
            update.Parameters.AddWithValue("$expected", expectedState.ToString());
            if (await update.ExecuteNonQueryAsync(cancellationToken) != 1)
            {
                await transaction.RollbackAsync(cancellationToken);
                return false;
            }
        }

        var action = nextState switch
        {
            ManualJobState.Cancelled => "Manual job target cancelled",
            ManualJobState.StopRequested => "Manual job target stop requested",
            ManualJobState.Running => "Manual job target started",
            ManualJobState.Done => "Manual job target completed",
            ManualJobState.Incomplete => "Manual job target incomplete",
            ManualJobState.Failed => "Manual job target failed",
            _ => "Manual job target state changed"
        };
        await SqliteAuditTransactionWriter.InsertAsync(
            connection, transaction, actor, action,
            $"Job {jobId}; target {hostname}; previous state {expectedState}; new state {nextState}. {outcome}",
            now, cancellationToken, $"manual-job:{jobId}");

        if (ManualJobStateRules.IsTerminal(nextState) && jobState is "Running" or "StopRequested")
        {
            await using var activeTargets = connection.CreateCommand();
            activeTargets.Transaction = transaction;
            activeTargets.CommandText = """
                SELECT COUNT(*)
                FROM manual_job_targets
                WHERE job_id = $job AND state IN ('Queued', 'Running', 'StopRequested');
                """;
            activeTargets.Parameters.AddWithValue("$job", jobId);
            var activeCount = Convert.ToInt64(await activeTargets.ExecuteScalarAsync(cancellationToken));

            if (activeCount == 0)
            {
                await using var summary = connection.CreateCommand();
                summary.Transaction = transaction;
                summary.CommandText = """
                    SELECT COUNT(*),
                           SUM(CASE WHEN state = 'Done' THEN 1 ELSE 0 END),
                           SUM(CASE WHEN state = 'Failed' THEN 1 ELSE 0 END),
                           SUM(CASE WHEN state = 'Cancelled' THEN 1 ELSE 0 END)
                    FROM manual_job_targets
                    WHERE job_id = $job;
                    """;
                summary.Parameters.AddWithValue("$job", jobId);
                await using var reader = await summary.ExecuteReaderAsync(cancellationToken);
                await reader.ReadAsync(cancellationToken);
                var totalTargets = reader.GetInt32(0);
                var doneTargets = reader.GetInt32(1);
                var failedTargets = reader.GetInt32(2);
                var cancelledTargets = reader.GetInt32(3);
                await reader.DisposeAsync();

                var finalState = doneTargets == totalTargets
                    ? ManualJobState.Done
                    : jobState == "StopRequested" && cancelledTargets == totalTargets
                        ? ManualJobState.Cancelled
                        : failedTargets > 0
                            ? ManualJobState.Failed
                            : ManualJobState.Incomplete;
                var finalOutcome = finalState switch
                {
                    ManualJobState.Done => "All endpoint targets independently completed successfully.",
                    ManualJobState.Cancelled => "All endpoint targets were safely cancelled after the stop request.",
                    ManualJobState.Failed => "One or more endpoint targets failed; no active targets remain.",
                    _ => "All endpoint targets reached terminal states, but one or more did not complete successfully."
                };
                await using var completeJob = connection.CreateCommand();
                completeJob.Transaction = transaction;
                completeJob.CommandText = """
                    UPDATE manual_jobs
                    SET state = $next, finished_utc = $now, outcome = $outcome
                    WHERE id = $job AND state = $expected;
                    """;
                completeJob.Parameters.AddWithValue("$next", finalState.ToString());
                completeJob.Parameters.AddWithValue("$now", now.ToString("O"));
                completeJob.Parameters.AddWithValue("$outcome", finalOutcome);
                completeJob.Parameters.AddWithValue("$job", jobId);
                completeJob.Parameters.AddWithValue("$expected", jobState);
                if (await completeJob.ExecuteNonQueryAsync(cancellationToken) == 1)
                {
                    var parentAction = finalState switch
                    {
                        ManualJobState.Done => "Manual job completed",
                        ManualJobState.Cancelled => "Manual job cancelled",
                        ManualJobState.Failed => "Manual job failed",
                        _ => "Manual job incomplete"
                    };
                    await SqliteAuditTransactionWriter.InsertAsync(
                        connection, transaction, actor, parentAction,
                        $"Job {jobId}; previous state {jobState}; new state {finalState}. {finalOutcome}",
                        now, cancellationToken, $"manual-job:{jobId}");
                }
            }
        }

        await transaction.CommitAsync(cancellationToken);
        return true;
    }

    public async Task<bool> UpdateTargetProgressAsync(
        string jobId, string hostname, int progressPercent, string progressMessage,
        CancellationToken cancellationToken)
    {
        if (!Guid.TryParseExact(jobId, "N", out _) ||
            !ActiveDirectoryComputerRules.IsValidComputerName(hostname) ||
            progressPercent is < 0 or > 100)
            return false;

        progressMessage = SanitizeJobText(progressMessage);
        if (progressMessage.Length > 512)
            progressMessage = progressMessage[..512];

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE manual_job_targets
            SET progress_percent = $percent, progress_message = $message
            WHERE job_id = $job AND hostname = $hostname COLLATE NOCASE
              AND state IN ('Running', 'StopRequested');
            """;
        command.Parameters.AddWithValue("$percent", progressPercent);
        command.Parameters.AddWithValue("$message", progressMessage);
        command.Parameters.AddWithValue("$job", jobId);
        command.Parameters.AddWithValue("$hostname", hostname);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }


    private static string SanitizeJobText(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        var safe = value.Length > 2000 ? value[..2000] : value;

        // Redact authentication headers before generic key/value pairs so an
        // Authorization: Bearer value cannot leave the bearer token behind.
        safe = Regex.Replace(safe, @"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", "$1 [REDACTED]");
        safe = Regex.Replace(safe,
            @"(?im)(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)",
            "$1[REDACTED]$2");
        safe = Regex.Replace(safe,
            @"(?i)([""']?(?:password|passwd|pwd|secret|token|access[_-]?token|refresh[_-]?token|client[_-]?secret|api[_-]?key|authorization|credential)[""']?\s*[:=]\s*)(?:""[^""]*""|'[^']*'|[^\s,;&}\]]+)",
            "$1[REDACTED]");
        safe = Regex.Replace(safe, @"(?i)(://)[^/@\s:]+:[^/@\s]+@", "$1[REDACTED]@");
        safe = Regex.Replace(safe, @"\bAKIA[0-9A-Z]{16}\b", "[REDACTED]");
        safe = Regex.Replace(safe,
            @"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
            "[REDACTED]");
        return safe;
    }
}
