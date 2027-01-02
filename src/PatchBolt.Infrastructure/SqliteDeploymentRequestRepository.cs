using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

/// <summary>Persists manual deployment requests and fail-closed preflight decisions. It never executes installers or contacts endpoints.</summary>
public sealed class SqliteDeploymentRequestRepository : IDeploymentRequestRepository
{
    private readonly string _connectionString;
    private readonly IPackageApplicabilityAssessmentService? _applicability;
    private readonly IPackageSignerEvidenceValidator? _signerEvidenceValidator;
    private readonly string? _packageDirectory;

    public SqliteDeploymentRequestRepository(
        string databasePath,
        IPackageApplicabilityAssessmentService? applicability = null,
        IPackageSignerEvidenceValidator? signerEvidenceValidator = null,
        string? packageDirectory = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath, Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared, ForeignKeys = true, DefaultTimeout = 10
        }.ToString();
        _applicability = applicability;
        _signerEvidenceValidator = signerEvidenceValidator;
        _packageDirectory = string.IsNullOrWhiteSpace(packageDirectory)
            ? null : Path.GetFullPath(packageDirectory);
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
        var signerEvidence = _signerEvidenceValidator is null
            ? new PackageSignerEvidenceValidationResult(false, "ValidatorUnavailable",
                "Fresh package signer evidence validation is not configured.", null, now)
            : await _signerEvidenceValidator.ValidateAsync(input.PackageArtifactId, actor, cancellationToken);
        // Fetch and append signed source evidence before taking the deployment-request
        // write lock. The transactional preflight below revalidates the persisted record.
        if (_applicability is not null)
            await IngestApplicabilityEvidenceAsync(input.PackageArtifactId, targets, updates, now, cancellationToken);
        string signatureStatus = "Missing";
        string? packageSha256 = null;
        long? packageSizeBytes = null;
        string? packageExtension = null;
        string? packageFileName = null;
        string? signerThumbprint = null;
        DateTimeOffset? signatureCheckedUtc = null;
        bool operatingSystemTrustValid = false;
        bool artifactBytesUnchanged = false;
        bool publisherPolicyAccepted = false;
        FileStream? packageLease = null;

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);

        await using (var package = connection.CreateCommand())
        {
            package.Transaction = transaction;
            package.CommandText = """
                SELECT signature_status, os_trust_valid, artifact_bytes_unchanged,
                       publisher_policy_accepted, signature_checked_utc, signer_thumbprint,
                       sha256, size_bytes, package_extension, file_name
                FROM package_artifacts WHERE id = $id;
                """;
            package.Parameters.AddWithValue("$id", input.PackageArtifactId);
            await using var reader = await package.ExecuteReaderAsync(cancellationToken);
            if (await reader.ReadAsync(cancellationToken))
            {
                signatureStatus = reader.GetString(0);
                operatingSystemTrustValid = reader.GetInt32(1) == 1;
                artifactBytesUnchanged = reader.GetInt32(2) == 1;
                publisherPolicyAccepted = reader.GetInt32(3) == 1;
                signerThumbprint = reader.IsDBNull(5) ? null : reader.GetString(5);
                packageSha256 = reader.GetString(6);
                packageSizeBytes = reader.GetInt64(7);
                packageExtension = reader.GetString(8);
                packageFileName = reader.GetString(9);
                if (!reader.IsDBNull(4) &&
                    DateTimeOffset.TryParse(reader.GetString(4),
                        System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.None, out var parsedSignatureCheckedUtc))
                    signatureCheckedUtc = parsedSignatureCheckedUtc;
                if (!string.Equals(signatureStatus, "Verified", StringComparison.Ordinal))
                    blockers.Add("PackageNotVerified");
                if (reader.GetInt32(1) != 1 || reader.GetInt32(2) != 1 || reader.GetInt32(3) != 1 ||
                    reader.IsDBNull(4) || reader.IsDBNull(5) ||
                    reader.GetString(5).Length is not (40 or 64))
                    blockers.Add("PackageTrustEvidenceIncomplete");
                else if (!DateTimeOffset.TryParse(reader.GetString(4),
                             System.Globalization.CultureInfo.InvariantCulture,
                             System.Globalization.DateTimeStyles.None, out var signatureChecked) ||
                         now - signatureChecked > TimeSpan.FromHours(24) ||
                         signatureChecked > now.AddMinutes(2))
                    blockers.Add("PackageSignatureEvidenceStale");
                if (!signerEvidence.Accepted)
                {
                    blockers.Add("AuthoritativePackageSignerBindingUnavailable");
                    blockers.Add("PackageSignerEvidenceUnavailable:" + signerEvidence.Code);
                }
            }
            else
            {
                throw new ArgumentException("The selected package artifact does not exist in the central package library.", nameof(input));
            }
        }

        if (signerEvidence.Accepted)
        {
            try
            {
                packageLease = await OpenVerifiedArtifactLeaseForApprovalAsync(
                    connection, transaction, input.PackageArtifactId, signerEvidence, cancellationToken);
            }
            catch (Exception exception) when (exception is InvalidOperationException or IOException or UnauthorizedAccessException)
            {
                signerEvidence = signerEvidence with
                {
                    Accepted = false,
                    Code = "SignerEvidenceChangedBeforeRequestPersistence",
                    Message = "The package bytes, signer evidence or active publisher policy changed after revalidation."
                };
                blockers.Add("AuthoritativePackageSignerBindingUnavailable");
                blockers.Add("PackageSignerEvidenceUnavailable:" + signerEvidence.Code);
            }
        }
        await using var heldPackageLease = packageLease;

        var endpointEvidence = new List<string>();
        var applicabilityEvidence = new List<string>();
        foreach (var hostname in targets)
        {
            string? collectedText = null;
            string? lifecycleStatus = null;
            string? resultJson = null;
            string? endpointRole = null;
            await using (var endpoint = connection.CreateCommand())
            {
                endpoint.Transaction = transaction;
                endpoint.CommandText = """
                    SELECT scan.collected_utc, scan.lifecycle_status, scan.result_json, device.role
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
                    ORDER BY scan.collected_utc DESC
                    LIMIT 1;
                    """;
                endpoint.Parameters.AddWithValue("$hostname", hostname);
                endpoint.Parameters.AddWithValue("$minimum", now.AddMinutes(-30).ToString("O"));
                endpoint.Parameters.AddWithValue("$maximum", now.AddMinutes(2).ToString("O"));
                await using var reader = await endpoint.ExecuteReaderAsync(cancellationToken);
                if (await reader.ReadAsync(cancellationToken))
                {
                    collectedText = reader.GetString(0);
                    lifecycleStatus = reader.GetString(1);
                    resultJson = reader.GetString(2);
                    endpointRole = reader.GetString(3);
                }
            }

            if (resultJson is null)
            {
                endpointEvidence.Add(hostname + "=MissingFreshVerifiedScan");
                blockers.Add("FreshVerifiedScanMissing:" + hostname);
                blockers.Add("EndpointIdentityUnverified:" + hostname);
                blockers.Add("CurrentEndpointCapacityPowerAndServicingEvidenceUnavailable:" + hostname);
            }
            else
            {
                try
                {
                    var scan = EndpointScanResultParser.Parse(resultJson);
                    var collected = DateTimeOffset.Parse(collectedText!, System.Globalization.CultureInfo.InvariantCulture);
                    if (!string.Equals(scan.ComputerName, hostname, StringComparison.OrdinalIgnoreCase) ||
                        now - collected > TimeSpan.FromMinutes(30) || collected > now.AddMinutes(2))
                        blockers.Add("EndpointScanStaleOrMismatched:" + hostname);

                    var isWorkstation = string.Equals(endpointRole, "Workstation", StringComparison.OrdinalIgnoreCase);
                    if (!isWorkstation) blockers.Add("ProtectedEndpointRole:" + hostname);
                    var os = scan.OperatingSystem;
                    if (!os.Contains("Windows 10", StringComparison.OrdinalIgnoreCase) &&
                        !os.Contains("Windows 11", StringComparison.OrdinalIgnoreCase))
                        blockers.Add("ProtectedEndpointOsType:" + hostname);
                    if (!string.Equals(lifecycleStatus, "Supported", StringComparison.Ordinal))
                        blockers.Add("EndpointLifecycleUnsupportedOrUnknown:" + hostname);
                    if (scan.PendingReboot) blockers.Add("PendingReboot:" + hostname);

                    var selectedUpdatesPresent = updates.All(selected =>
                        UpdateIdentityRules.IsValid(selected) &&
                        scan.Updates.Any(observed => observed.UpdateId is not null &&
                            observed.RevisionNumber is not null &&
                            string.Equals(observed.UpdateId + ":" + observed.RevisionNumber.Value.ToString(
                                System.Globalization.CultureInfo.InvariantCulture),
                                UpdateIdentityRules.Normalize(selected), StringComparison.OrdinalIgnoreCase)));
                    if (!selectedUpdatesPresent)
                        blockers.Add("SelectedUpdateEvidenceMissing:" + hostname);

                    var windowsProduct = scan.OperatingSystem.StartsWith("Microsoft Windows 10 ", StringComparison.Ordinal)
                        ? "Windows 10"
                        : scan.OperatingSystem.StartsWith("Microsoft Windows 11 ", StringComparison.Ordinal)
                            ? "Windows 11" : "";
                    var endpointProfile = new EndpointApplicabilityProfile(
                        windowsProduct, scan.Edition, scan.Architecture, scan.Build);
                    foreach (var selectedUpdate in updates)
                    {
                        if (!UpdateIdentityRules.IsValid(selectedUpdate))
                        {
                            blockers.Add("UpdateIdentityNotExact:" + hostname + ":" + selectedUpdate);
                            continue;
                        }
                        if (_applicability is null)
                        {
                            blockers.Add("TrustedPackageOsBuildApplicabilityUnavailable:" + hostname + ":" + selectedUpdate);
                            continue;
                        }
                        var evaluation = await _applicability.RevalidateAsync(
                            packageSha256!, selectedUpdate, endpointProfile, now, cancellationToken);
                        if (evaluation.Assessment.Status != PackageApplicabilityStatus.Applicable)
                            blockers.Add("PackageApplicability:" + hostname + ":" + selectedUpdate + ":" + evaluation.Assessment.Code);
                        else
                            applicabilityEvidence.Add(hostname + "|" + selectedUpdate + "|" +
                                evaluation.EvidenceId + "|" + evaluation.PayloadSha256);
                    }

                    // Inventory/scan evidence is not a live identity probe. No remote transport is
                    // permitted in this workflow, so identity remains explicitly unverified.
                    blockers.Add("LiveEndpointIdentityVerificationUnavailable:" + hostname);
                    // The scan contract does not include live free-space, power or servicing-process facts.
                    blockers.Add("CurrentEndpointCapacityPowerAndServicingEvidenceUnavailable:" + hostname);
                    endpointEvidence.Add(hostname + "=ScanParsed;CollectedUtc=" + collected.ToString("O") +
                        ";Role=" + endpointRole + ";Lifecycle=" + lifecycleStatus +
                        ";PendingReboot=" + scan.PendingReboot + ";ObservedUpdates=" + scan.Updates.Count);
                }
                catch (Exception exception) when (exception is FormatException or InvalidOperationException)
                {
                    blockers.Add("EndpointScanEvidenceInvalid:" + hostname);
                    endpointEvidence.Add(hostname + "=InvalidScanEvidence");
                }
            }

            await using var activeJob = connection.CreateCommand();
            activeJob.Transaction = transaction;
            activeJob.CommandText = """
                SELECT COUNT(*)
                FROM manual_job_targets target
                JOIN manual_jobs job ON job.id = target.job_id
                WHERE target.hostname = $hostname COLLATE NOCASE
                  AND target.state IN ('Queued', 'Running', 'StopRequested')
                  AND job.state IN ('Queued', 'Running', 'StopRequested');
                """;
            activeJob.Parameters.AddWithValue("$hostname", hostname);
            var activeCount = Convert.ToInt32(await activeJob.ExecuteScalarAsync(cancellationToken),
                System.Globalization.CultureInfo.InvariantCulture);
            if (activeCount > 0) blockers.Add("ActiveJobConflict:" + hostname);
        }

        // These are hard blockers until independently verifiable, persisted evidence sources exist.
        // Catalogue observations are never promoted into package trust or applicability evidence.
        if (applicabilityEvidence.Count != targets.Length * updates.Length)
            blockers.Add("TrustedPackageOsBuildApplicabilityUnavailable");
        blockers.Add("PersistedSuccessfulPilotEvidenceUnavailable");

        var state = blockers.Count == 0 ? "PendingApproval" : "Blocked";
        var targetJson = JsonSerializer.Serialize(targets);
        var updateJson = JsonSerializer.Serialize(updates);
        var blockerJson = JsonSerializer.Serialize(blockers);
        var evidenceJson = JsonSerializer.Serialize(new
        {
            package = new
            {
                fileName = packageFileName,
                sha256 = packageSha256,
                sizeBytes = packageSizeBytes,
                extension = packageExtension,
                signatureStatus,
                operatingSystemTrustValid,
                artifactBytesUnchanged,
                publisherPolicyAccepted,
                signatureCheckedUtc,
                signerThumbprint,
                signerBindingAuthoritative = false
            },
            endpointEvidence,
            endpointScanFreshnessLimitMinutes = 30,
            applicabilityEvidence,
            trustedOsBuildApplicabilityAvailable = updates.Length > 0 &&
                applicabilityEvidence.Count == targets.Length * updates.Length,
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
        var packageArtifactId = await GetPackageArtifactIdAsync(id, cancellationToken);
        if (packageArtifactId is null) return null;
        if (_signerEvidenceValidator is null)
            throw new InvalidOperationException("Approval is blocked because fresh package signer evidence validation is not configured.");
        var signerEvidence = await _signerEvidenceValidator.ValidateAsync(packageArtifactId, actor, cancellationToken);
        if (!signerEvidence.Accepted)
            throw new InvalidOperationException("Approval is blocked because package signer evidence could not be revalidated: " + signerEvidence.Code + ".");

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);
        var current = await ReadOneAsync(connection, transaction, id, cancellationToken);
        if (current is null) return null;
        var now = DateTimeOffset.UtcNow;
        var applicabilityBlockers = await RevalidateApplicabilityAsync(
            connection, transaction, current, now, cancellationToken);
        if (applicabilityBlockers.Count > 0)
        {
            await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor.Trim(),
                "Deployment request approval denied",
                $"Request {id}; applicability revalidation failed; blockers: {string.Join(",", applicabilityBlockers)}.",
                now, cancellationToken, $"deployment-request:{id}");
            await transaction.CommitAsync(cancellationToken);
            throw new InvalidOperationException("Applicability evidence revalidation failed: " +
                string.Join(",", applicabilityBlockers));
        }
        if (!DeploymentRequestRules.CanApprove(current.Blockers, current.RequestedBy, actor) ||
            current.State != "PendingApproval")
        {
            await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor.Trim(),
                "Deployment request approval denied",
                $"Request {id}; approval policy denied the transition; state: {current.State}.",
                now, cancellationToken, $"deployment-request:{id}");
            await transaction.CommitAsync(cancellationToken);
            throw new InvalidOperationException("Approval is blocked because one or more required evidence gates are missing, or self-approval was attempted.");
        }

        FileStream artifactLease;
        try
        {
            artifactLease = await OpenVerifiedArtifactLeaseForApprovalAsync(
                connection, transaction, packageArtifactId, signerEvidence, cancellationToken);
        }
        catch (Exception exception) when (exception is InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor.Trim(),
                "Deployment request approval denied",
                $"Request {id}; signer/artifact revalidation failed: {exception.GetType().Name}.",
                now, cancellationToken, $"deployment-request:{id}");
            await transaction.CommitAsync(cancellationToken);
            throw new InvalidOperationException("Approval is blocked because signer evidence or exact package bytes changed.", exception);
        }
        await using var heldArtifactLease = artifactLease;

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

    private async Task IngestApplicabilityEvidenceAsync(
        string packageArtifactId, IReadOnlyList<string> targets, IReadOnlyList<string> updates,
        DateTimeOffset now, CancellationToken cancellationToken)
    {
        string? packageHash;
        await using (var connection = new SqliteConnection(_connectionString))
        {
            await connection.OpenAsync(cancellationToken);
            await using var package = connection.CreateCommand();
            package.CommandText = "SELECT sha256 FROM package_artifacts WHERE id = $id;";
            package.Parameters.AddWithValue("$id", packageArtifactId);
            packageHash = await package.ExecuteScalarAsync(cancellationToken) as string;
        }
        if (!PackageArtifactRules.IsValidSha256(packageHash)) return;

        foreach (var hostname in targets)
        {
            string? resultJson = null;
            string? collectedText = null;
            await using (var connection = new SqliteConnection(_connectionString))
            {
                await connection.OpenAsync(cancellationToken);
                await using var scanCommand = connection.CreateCommand();
                scanCommand.CommandText = """
                    SELECT scan.result_json, scan.collected_utc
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
                      AND scan.collected_utc >= $minimum AND scan.collected_utc <= $maximum
                    ORDER BY scan.collected_utc DESC LIMIT 1;
                    """;
                scanCommand.Parameters.AddWithValue("$hostname", hostname);
                scanCommand.Parameters.AddWithValue("$minimum", now.AddMinutes(-30).ToString("O"));
                scanCommand.Parameters.AddWithValue("$maximum", now.AddMinutes(2).ToString("O"));
                await using var reader = await scanCommand.ExecuteReaderAsync(cancellationToken);
                if (await reader.ReadAsync(cancellationToken))
                {
                    resultJson = reader.GetString(0);
                    collectedText = reader.GetString(1);
                }
            }
            if (resultJson is null ||
                !DateTimeOffset.TryParse(collectedText, System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.RoundtripKind, out var collected) ||
                now - collected > TimeSpan.FromMinutes(30) || collected > now.AddMinutes(2))
                continue;

            EndpointScanResult scan;
            try { scan = EndpointScanResultParser.Parse(resultJson); }
            catch (Exception exception) when (exception is FormatException or InvalidOperationException) { continue; }
            var product = scan.OperatingSystem.StartsWith("Microsoft Windows 10 ", StringComparison.Ordinal)
                ? "Windows 10"
                : scan.OperatingSystem.StartsWith("Microsoft Windows 11 ", StringComparison.Ordinal)
                    ? "Windows 11" : "";
            var profile = new EndpointApplicabilityProfile(product, scan.Edition, scan.Architecture, scan.Build);
            foreach (var update in updates)
            {
                if (!UpdateIdentityRules.IsValid(update)) continue;
                await _applicability!.EvaluateAndPersistAsync(
                    packageHash, update, profile, now, cancellationToken);
            }
        }
    }

    private async Task<IReadOnlyList<string>> RevalidateApplicabilityAsync(
        SqliteConnection connection, SqliteTransaction transaction,
        DeploymentRequestRecord request, DateTimeOffset now, CancellationToken cancellationToken)
    {
        var blockers = new List<string>();
        if (_applicability is null)
        {
            blockers.Add("ApplicabilityEvidenceProviderUnavailable");
            return blockers;
        }

        string? packageHash = null;
        await using (var package = connection.CreateCommand())
        {
            package.Transaction = transaction;
            package.CommandText = "SELECT sha256 FROM package_artifacts WHERE id = $id;";
            package.Parameters.AddWithValue("$id", request.PackageArtifactId);
            packageHash = await package.ExecuteScalarAsync(cancellationToken) as string;
        }
        if (!PackageArtifactRules.IsValidSha256(packageHash))
        {
            blockers.Add("PackageHashInvalid");
            return blockers;
        }

        foreach (var hostname in request.Targets)
        {
            string? resultJson = null;
            string? collectedText = null;
            await using (var scanCommand = connection.CreateCommand())
            {
                scanCommand.Transaction = transaction;
                scanCommand.CommandText = """
                    SELECT scan.result_json, scan.collected_utc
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
                    ORDER BY scan.collected_utc DESC LIMIT 1;
                    """;
                scanCommand.Parameters.AddWithValue("$hostname", hostname);
                await using var reader = await scanCommand.ExecuteReaderAsync(cancellationToken);
                if (await reader.ReadAsync(cancellationToken))
                {
                    resultJson = reader.GetString(0);
                    collectedText = reader.GetString(1);
                }
            }
            if (resultJson is null || !DateTimeOffset.TryParse(collectedText,
                    System.Globalization.CultureInfo.InvariantCulture,
                    System.Globalization.DateTimeStyles.RoundtripKind, out var collected) ||
                now - collected > TimeSpan.FromMinutes(30) || collected > now.AddMinutes(2))
            {
                blockers.Add("EndpointScanStaleOrMissing:" + hostname);
                continue;
            }

            EndpointScanResult scan;
            try { scan = EndpointScanResultParser.Parse(resultJson); }
            catch (Exception ex) when (ex is FormatException or InvalidOperationException)
            {
                blockers.Add("EndpointScanEvidenceInvalid:" + hostname);
                continue;
            }

            var product = scan.OperatingSystem.StartsWith("Microsoft Windows 10 ", StringComparison.Ordinal)
                ? "Windows 10"
                : scan.OperatingSystem.StartsWith("Microsoft Windows 11 ", StringComparison.Ordinal)
                    ? "Windows 11" : "";
            var profile = new EndpointApplicabilityProfile(product, scan.Edition, scan.Architecture, scan.Build);
            foreach (var update in request.Updates)
            {
                if (!UpdateIdentityRules.IsValid(update))
                {
                    blockers.Add("UpdateIdentityNotExact:" + hostname + ":" + update);
                    continue;
                }
                var exactScanIdentity = scan.Updates.Any(observed => observed.UpdateId is not null &&
                    observed.RevisionNumber is not null &&
                    string.Equals(observed.UpdateId + ":" + observed.RevisionNumber.Value.ToString(
                        System.Globalization.CultureInfo.InvariantCulture),
                        UpdateIdentityRules.Normalize(update), StringComparison.OrdinalIgnoreCase));
                if (!exactScanIdentity)
                {
                    blockers.Add("SelectedUpdateEvidenceMissing:" + hostname + ":" + update);
                    continue;
                }
                var evaluation = await _applicability.RevalidateAsync(
                    packageHash, update, profile, now, cancellationToken);
                if (evaluation.Assessment.Status != PackageApplicabilityStatus.Applicable)
                    blockers.Add("PackageApplicabilityRevalidation:" + hostname + ":" + update + ":" +
                        evaluation.Assessment.Code);
            }
        }
        return blockers;
    }

    private async Task<string?> GetPackageArtifactIdAsync(string id, CancellationToken cancellationToken)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT package_artifact_id FROM deployment_requests WHERE id = $id;";
        command.Parameters.AddWithValue("$id", id);
        return await command.ExecuteScalarAsync(cancellationToken) as string;
    }

    private async Task<FileStream> OpenVerifiedArtifactLeaseForApprovalAsync(
        SqliteConnection connection,
        SqliteTransaction transaction,
        string artifactId,
        PackageSignerEvidenceValidationResult evidence,
        CancellationToken cancellationToken)
    {
        var approvalCheckUtc = DateTimeOffset.UtcNow;
        if (approvalCheckUtc - evidence.CheckedUtc > TimeSpan.FromMinutes(2) ||
            evidence.CheckedUtc > approvalCheckUtc.AddMinutes(2))
            throw new InvalidOperationException("Approval is blocked because the signer verification evidence is stale.");

        if (_packageDirectory is null ||
            string.IsNullOrWhiteSpace(evidence.ArtifactSha256) ||
            evidence.ArtifactSizeBytes is null or <= 0 ||
            string.IsNullOrWhiteSpace(evidence.SignerThumbprintSha256) ||
            string.IsNullOrWhiteSpace(evidence.EvidenceDigestSha256))
            throw new InvalidOperationException("Approval is blocked because the authoritative signer evidence snapshot is incomplete.");

        string? storedRelativePath = null;
        string? sha256 = null;
        string? signerThumbprint = null;
        string? evidenceDigest = null;
        string? packageExtension = null;
        long sizeBytes = 0;
        string? signatureStatus = null;
        bool trustValid = false;
        bool bytesUnchanged = false;
        bool publisherAccepted = false;
        bool activePublisher = false;

        await using (var command = connection.CreateCommand())
        {
            command.Transaction = transaction;
            command.CommandText = """
                SELECT pa.stored_relative_path, pa.sha256, pa.size_bytes, pa.package_extension,
                       pa.signature_status, pa.signer_thumbprint, pa.os_trust_valid,
                       pa.artifact_bytes_unchanged, pa.publisher_policy_accepted,
                       se.evidence_digest_sha256,
                       EXISTS (
                           SELECT 1 FROM publisher_allowlist p
                           WHERE p.revoked_utc IS NULL
                             AND upper(p.thumbprint) = upper(pa.signer_thumbprint)
                             AND instr(',' || lower(p.allowed_extensions) || ',',
                                       ',' || lower(pa.package_extension) || ',') > 0
                       )
                FROM package_artifacts pa
                LEFT JOIN package_signer_evidence se ON se.id = (
                    SELECT latest.id
                    FROM package_signer_evidence latest
                    WHERE latest.artifact_id = pa.id
                    ORDER BY latest.captured_utc DESC, latest.id DESC
                    LIMIT 1
                )
                WHERE pa.id = $id;
                """;
            command.Parameters.AddWithValue("$id", artifactId);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
                throw new InvalidOperationException("Approval is blocked because the package artifact no longer exists.");
            storedRelativePath = reader.GetString(0);
            sha256 = reader.GetString(1);
            sizeBytes = reader.GetInt64(2);
            packageExtension = reader.GetString(3);
            signatureStatus = reader.GetString(4);
            signerThumbprint = reader.GetString(5);
            trustValid = reader.GetInt32(6) == 1;
            bytesUnchanged = reader.GetInt32(7) == 1;
            publisherAccepted = reader.GetInt32(8) == 1;
            evidenceDigest = reader.IsDBNull(9) ? null : reader.GetString(9);
            activePublisher = reader.GetInt32(10) == 1;
        }

        if (!string.Equals(signatureStatus, "Verified", StringComparison.Ordinal) ||
            !trustValid || !bytesUnchanged || !publisherAccepted || !activePublisher ||
            !string.Equals(sha256, evidence.ArtifactSha256, StringComparison.OrdinalIgnoreCase) ||
            sizeBytes != evidence.ArtifactSizeBytes ||
            !string.Equals(signerThumbprint, evidence.SignerThumbprintSha256, StringComparison.Ordinal) ||
            !string.Equals(evidenceDigest, evidence.EvidenceDigestSha256, StringComparison.Ordinal))
            throw new InvalidOperationException("Approval is blocked because package trust, publisher policy or signer evidence changed after revalidation.");

        var packagePath = Path.GetFullPath(Path.Combine(_packageDirectory, storedRelativePath!));
        var relative = Path.GetRelativePath(_packageDirectory, packagePath);
        if (Path.IsPathRooted(relative) || relative == ".." ||
            relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) ||
            relative.StartsWith(".." + Path.AltDirectorySeparatorChar, StringComparison.Ordinal))
            throw new InvalidOperationException("Approval is blocked because the package path escapes the repository.");
        PackageStoragePathGuard.EnsureNoReparsePointInPath(packagePath);

        var lease = new FileStream(packagePath, FileMode.Open, FileAccess.Read, FileShare.Read,
            1024 * 1024, FileOptions.Asynchronous | FileOptions.SequentialScan);
        try
        {
            if (lease.Length != sizeBytes)
                throw new InvalidOperationException("Approval is blocked because the package size changed after signer revalidation.");
            var actualHash = Convert.ToHexString(await SHA256.HashDataAsync(lease, cancellationToken));
            if (!string.Equals(actualHash, sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Approval is blocked because the package bytes changed after signer revalidation.");
            lease.Position = 0;
            return lease;
        }
        catch
        {
            await lease.DisposeAsync();
            throw;
        }
    }

    private async Task<string?> GetPackageArtifactIdAsync(string id, CancellationToken cancellationToken)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT package_artifact_id FROM deployment_requests WHERE id = $id;";
        command.Parameters.AddWithValue("$id", id);
        return await command.ExecuteScalarAsync(cancellationToken) as string;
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
