using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

public sealed class SqliteReadinessProbe
{
    private readonly string _connectionString;
    private readonly string _packageDirectory;
    private readonly IPackageSignerEvidenceIntegrityProtector? _integrityProtector;
    private readonly IPackageApplicabilityEvidenceIntegrityProtector? _applicabilityIntegrityProtector;

    public SqliteReadinessProbe(
        string databasePath, string packageDirectory,
        IPackageSignerEvidenceIntegrityProtector? integrityProtector = null,
        IPackageApplicabilityEvidenceIntegrityProtector? applicabilityIntegrityProtector = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(packageDirectory);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWrite,
            Cache = SqliteCacheMode.Shared,
            DefaultTimeout = 3
        }.ToString();
        _packageDirectory = Path.GetFullPath(packageDirectory);
        _integrityProtector = integrityProtector;
        _applicabilityIntegrityProtector = applicabilityIntegrityProtector;
    }

    public async Task<bool> IsReadyAsync(CancellationToken cancellationToken)
    {
        var integrityProtector = _integrityProtector;
        if (!Directory.Exists(_packageDirectory) ||
            integrityProtector is null || !integrityProtector.IsReady ||
            (_applicabilityIntegrityProtector is not null && !_applicabilityIntegrityProtector.IsReady))
            return false;

        try
        {
            await using var connection = new SqliteConnection(_connectionString);
            await connection.OpenAsync(cancellationToken);
            await using var integrity = connection.CreateCommand();
            integrity.CommandText = "PRAGMA quick_check(1);";
            if (!string.Equals(Convert.ToString(await integrity.ExecuteScalarAsync(cancellationToken)),
                    "ok", StringComparison.OrdinalIgnoreCase))
                return false;

            await using var schema = connection.CreateCommand();
            schema.CommandText = """
                SELECT CASE
                    WHEN (SELECT COALESCE(MAX(version), 0) FROM schema_migrations) >= 26
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'devices')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'audit_events')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'device_identity_history')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'endpoint_identity_baselines')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'saved_inventory_views')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'manual_jobs')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'manual_job_targets')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'endpoint_scan_results')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'package_artifacts')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'package_signer_evidence')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'package_applicability_evidence')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'publisher_allowlist')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'package_repository_operations')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'package_repository_cleanup_previews')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'deployment_requests')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'deployment_request_reviews')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'lifecycle_sync_runs')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'lifecycle_catalog_snapshots')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'lifecycle_catalog_records')
                     AND EXISTS (SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'lifecycle_catalog_state')
                    THEN 1 ELSE 0 END;
                """;
            if (Convert.ToInt32(await schema.ExecuteScalarAsync(cancellationToken)) != 1)
                return false;

            // Every persisted evidence row must remain verifiable after key rotation.
            await using (var evidenceKeys = connection.CreateCommand())
            {
                evidenceKeys.CommandText = "SELECT DISTINCT evidence_hmac_key_id FROM package_signer_evidence;";
                await using var keyReader = await evidenceKeys.ExecuteReaderAsync(cancellationToken);
                while (await keyReader.ReadAsync(cancellationToken))
                {
                    if (!integrityProtector.CanVerify(keyReader.GetString(0)))
                        return false;
                }
            }

            // Existence alone does not prove the IIS identity can persist package bytes.
            var probePath = Path.Combine(_packageDirectory, ".patchbolt-readiness-" + Guid.NewGuid().ToString("N"));
            try
            {
                await using var probe = new FileStream(probePath, FileMode.CreateNew, FileAccess.Write,
                    FileShare.None, 1, FileOptions.Asynchronous | FileOptions.DeleteOnClose);
                await probe.WriteAsync(new byte[] { 0x50 }, cancellationToken);
                await probe.FlushAsync(cancellationToken);
            }
            finally
            {
                if (File.Exists(probePath))
                    File.Delete(probePath);
            }
            return true;
        }
        catch (SqliteException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }
}