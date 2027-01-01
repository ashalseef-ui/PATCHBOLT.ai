using System.Text.Json;
using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

/// <summary>Persists manual deployment requests and fail-closed preflight decisions. It never executes installers or contacts endpoints.</summary>
public sealed class SqliteDeploymentRequestRepository : IDeploymentRequestRepository
{
    private readonly string _connectionString;

    public SqliteDeploymentRequestRepository(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath, Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared, ForeignKeys = true, DefaultTimeout = 10
        }.ToString();
        SqliteSchemaInitializer.Initialize(databasePath);
    }

    public async Task<DeploymentRequestRecord> CreateAsync(
        DeploymentRequestInput input, string actor, CancellationToken cancellationToken)
    {
        if (!DeploymentRequestRules.TryValidate(input, actor, out var error))
            throw new ArgumentException(error, nameof(input));

        var id = Guid.NewGuid().ToString("N");
        var now = DateTimeOffset.UtcNow;
        var targets = input.Targets.Select(x => x.Trim().ToUpperInvariant()).ToArray();
        var updates = input.Updates.Select(x => x.Trim()).ToArray();
        var blockers = new List<string>();
        string signatureStatus = "Missing";

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);

        await using (var package = connection.CreateCommand())
        {
            package.Transaction = transaction;
            package.CommandText = """
                SELECT signature_status, os_trust_valid, artifact_bytes_unchanged,
                       publisher_policy_accepted, signature_checked_utc, signer_thumbprint
                FROM package_artifacts WHERE id = $id;
                """;
            package.Parameters.AddWithValue("$id", input.PackageArtifactId);
            await using var reader = await package.ExecuteReaderAsync(cancellationToken);
            if (await reader.ReadAsync(cancellationToken))
            {
                signatureStatus = reader.GetString(0);
                if (!string.Equals(signatureStatus, "Verified", StringComparison.Ordinal))
                    blockers.Add("PackageNotVerified");
                if (reader.GetInt32(1) != 1 || reader.GetInt32(2) != 1 || reader.GetInt32(3) != 1 ||
                    reader.IsDBNull(4) || reader.IsDBNull(5) ||
                    reader.GetString(5).Length is not (40 or 64))
                    blockers.Add("PackageTrustEvidenceIncomplete");
                // Existing signature evidence does not yet establish production-grade exact signer-to-artifact binding.
                blockers.Add("AuthoritativePackageSignerBindingUnavailable");
            }
            else
            {
                blockers.Add("PackageArtifactNotFound");
            }
        }

        var endpointEvidence = new List<string>();
        foreach (var hostname in targets)
        {
            await using var endpoint = connection.CreateCommand();
            endpoint.Transaction = transaction;
            endpoint.CommandText = """
                SELECT EXISTS (
                    SELECT 1
                    FROM endpoint_scan_results scan
                    JOIN endpoint_identity_baselines baseline
                      ON baseline.id = scan.identity_baseline_id
                     AND baseline.hostname = scan.hostname COLLATE NOCASE
                     AND baseline.ad_object_guid = scan.ad_object_guid
                     AND baseline.lifecycle_state = 'Current'
                    JOIN devices device
                      ON device.hostname = scan.hostname COLLATE NOCASE
                     AND device.object_guid = scan.ad_object_guid
                     AND device.identity_status = 'AD identity matched'
                    WHERE scan.hostname = $hostname COLLATE NOCASE
                      AND scan.collected_utc >= $minimum
                      AND scan.collected_utc <= $maximum
                );
                """;
            endpoint.Parameters.AddWithValue("$hostname", hostname);
            endpoint.Parameters.AddWithValue("$minimum", now.AddMinutes(-30).ToString("O"));
            endpoint.Parameters.AddWithValue("$maximum", now.AddMinutes(2).ToString("O"));
            var present = Convert.ToInt32(await endpoint.ExecuteScalarAsync(cancellationToken),
                System.Globalization.CultureInfo.InvariantCulture) == 1;
            endpointEvidence.Add(hostname + "=" + (present ? "Verified" : "Missing"));
            if (!present) blockers.Add("FreshVerifiedScanMissing:" + hostname);
        }

        // No trusted package OS/build applicability record or persisted successful pilot workflow exists yet.
        blockers.Add("TrustedPackageOsBuildApplicabilityUnavailable");
        blockers.Add("PersistedSuccessfulPilotEvidenceUnavailable");

        var state = blockers.Count == 0 ? "PendingApproval" : "Blocked";
        var targetJson = JsonSerializer.Serialize(targets);
        var updateJson = JsonSerializer.Serialize(updates);
        var blockerJson = JsonSerializer.Serialize(blockers);
        var evidenceJson = JsonSerializer.Serialize(new
        {
            packageSignatureStatus = signatureStatus,
            packageSignerBindingAuthoritative = false,
            endpointEvidence,
            trustedOsBuildApplicabilityAvailable = false,
            successfulPilotEvidenceAvailable = false,
            evaluatedUtc = now
        });

        await using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO deployment_requests
                    (id, package_artifact_id, requested_by, requested_utc, state,
                     targets_json, updates_json, blockers_json, evidence_json)
                VALUES ($id, $package, $actor, $now, $state, $targets, $updates, $blockers, $evidence);
                """;
            insert.Parameters.AddWithValue("$id", id);
            insert.Parameters.AddWithValue("$package", input.PackageArtifactId);
            insert.Parameters.AddWithValue("$actor", actor.Trim());
            insert.Parameters.AddWithValue("$now", now.ToString("O"));
            insert.Parameters.AddWithValue("$state", state);
            insert.Parameters.AddWithValue("$targets", targetJson);
            insert.Parameters.AddWithValue("$updates", updateJson);
            insert.Parameters.AddWithValue("$blockers", blockerJson);
            insert.Parameters.AddWithValue("$evidence", evidenceJson);
            await insert.ExecuteNonQueryAsync(cancellationToken);
        }

        await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor.Trim(),
            "Deployment request created",
            $"Request {id}; package {input.PackageArtifactId}; targets {targets.Length}; updates {updates.Length}; state {state}; blockers {string.Join(",", blockers)}.",
            now, cancellationToken, $"deployment-request:{id}");
        await transaction.CommitAsync(cancellationToken);

        return new DeploymentRequestRecord(id, input.PackageArtifactId, actor.Trim(), now, state,
            targets, updates, blockers, null, null, null);
    }

    public async Task<IReadOnlyList<DeploymentRequestRecord>> GetRecentAsync(int take, CancellationToken cancellationToken)
    {
        if (take is < 1 or > 100) throw new ArgumentOutOfRangeException(nameof(take));
        var records = new List<DeploymentRequestRecord>();
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, package_artifact_id, requested_by, requested_utc, state,
                   targets_json, updates_json, blockers_json, reviewed_by, reviewed_utc, review_reason
            FROM deployment_requests ORDER BY requested_utc DESC LIMIT $take;
            """;
        command.Parameters.AddWithValue("$take", take);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken)) records.Add(Read(reader));
        return records;
    }

    public async Task<DeploymentRequestRecord?> ApproveAsync(string id, string actor, CancellationToken cancellationToken)
    {
        ValidateReview(id, actor);
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);
        var current = await ReadOneAsync(connection, transaction, id, cancellationToken);
        if (current is null) return null;
        if (!DeploymentRequestRules.CanApprove(current.Blockers, current.RequestedBy, actor) ||
            current.State != "PendingApproval")
            throw new InvalidOperationException("Approval is blocked because one or more required evidence gates are missing, or self-approval was attempted.");

        var now = DateTimeOffset.UtcNow;
        await using var update = connection.CreateCommand();
        update.Transaction = transaction;
        update.CommandText = """
            UPDATE deployment_requests
            SET state = 'Approved', reviewed_by = $actor, reviewed_utc = $now
            WHERE id = $id AND state = 'PendingApproval';
            """;
        update.Parameters.AddWithValue("$actor", actor.Trim());
        update.Parameters.AddWithValue("$now", now.ToString("O"));
        update.Parameters.AddWithValue("$id", id);
        if (await update.ExecuteNonQueryAsync(cancellationToken) != 1)
            throw new InvalidOperationException("Deployment request changed before approval.");
        await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor.Trim(),
            "Deployment request approved", $"Request {id}; approval only. No deployment was executed.", now, cancellationToken, $"deployment-request:{id}");
        await transaction.CommitAsync(cancellationToken);
        return current with { State = "Approved", ReviewedBy = actor.Trim(), ReviewedUtc = now };
    }

    public async Task<DeploymentRequestRecord?> RejectAsync(
        string id, string actor, string reason, CancellationToken cancellationToken)
    {
        ValidateReview(id, actor);
        if (string.IsNullOrWhiteSpace(reason) || reason.Trim().Length > 1000 || reason.Any(char.IsControl))
            throw new ArgumentException("A rejection reason of 1–1000 printable characters is required.", nameof(reason));
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);
        var current = await ReadOneAsync(connection, transaction, id, cancellationToken);
        if (current is null) return null;
        if (current.State is "Approved" or "Rejected")
            throw new InvalidOperationException("A terminal deployment request cannot be reviewed again.");
        var now = DateTimeOffset.UtcNow;
        await using var update = connection.CreateCommand();
        update.Transaction = transaction;
        update.CommandText = """
            UPDATE deployment_requests
            SET state = 'Rejected', reviewed_by = $actor, reviewed_utc = $now, review_reason = $reason
            WHERE id = $id AND state IN ('Blocked', 'PendingApproval');
            """;
        update.Parameters.AddWithValue("$actor", actor.Trim());
        update.Parameters.AddWithValue("$now", now.ToString("O"));
        update.Parameters.AddWithValue("$reason", reason.Trim());
        update.Parameters.AddWithValue("$id", id);
        if (await update.ExecuteNonQueryAsync(cancellationToken) != 1)
            throw new InvalidOperationException("Deployment request changed before rejection.");
        await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor.Trim(),
            "Deployment request rejected", $"Request {id}; reason: {reason.Trim()}.", now, cancellationToken, $"deployment-request:{id}");
        await transaction.CommitAsync(cancellationToken);
        return current with { State = "Rejected", ReviewedBy = actor.Trim(), ReviewedUtc = now, ReviewReason = reason.Trim() };
    }

    private static async Task<DeploymentRequestRecord?> ReadOneAsync(
        SqliteConnection connection, SqliteTransaction transaction, string id, CancellationToken cancellationToken)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            SELECT id, package_artifact_id, requested_by, requested_utc, state,
                   targets_json, updates_json, blockers_json, reviewed_by, reviewed_utc, review_reason
            FROM deployment_requests WHERE id = $id;
            """;
        command.Parameters.AddWithValue("$id", id);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? Read(reader) : null;
    }

    private static DeploymentRequestRecord Read(SqliteDataReader reader) => new(
        reader.GetString(0), reader.GetString(1), reader.GetString(2),
        DateTimeOffset.Parse(reader.GetString(3), System.Globalization.CultureInfo.InvariantCulture),
        reader.GetString(4),
        JsonSerializer.Deserialize<string[]>(reader.GetString(5)) ?? [],
        JsonSerializer.Deserialize<string[]>(reader.GetString(6)) ?? [],
        JsonSerializer.Deserialize<string[]>(reader.GetString(7)) ?? [],
        reader.IsDBNull(8) ? null : reader.GetString(8),
        reader.IsDBNull(9) ? null : DateTimeOffset.Parse(reader.GetString(9), System.Globalization.CultureInfo.InvariantCulture),
        reader.IsDBNull(10) ? null : reader.GetString(10));

    private static void ValidateReview(string id, string actor)
    {
        if (!Guid.TryParseExact(id, "N", out _)) throw new ArgumentException("Invalid deployment request ID.", nameof(id));
        if (string.IsNullOrWhiteSpace(actor) || actor.Trim().Length > 256 || actor.Any(char.IsControl))
            throw new ArgumentException("A valid authenticated reviewer identity is required.", nameof(actor));
    }
}
