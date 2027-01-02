using Microsoft.Data.Sqlite;

namespace PatchBolt.Infrastructure;

public static class SqliteSchemaInitializer
{
    private static readonly object InitializationLock = new();

    public static void Initialize(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        var fullPath = Path.GetFullPath(databasePath);
        Directory.CreateDirectory(Path.GetDirectoryName(fullPath)!);

        var connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = fullPath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            DefaultTimeout = 10
        }.ToString();

        lock (InitializationLock)
        {
            using var connection = new SqliteConnection(connectionString);
            connection.Open();

            using (var pragmas = connection.CreateCommand())
            {
                pragmas.CommandText = "PRAGMA busy_timeout=10000; PRAGMA journal_mode=WAL;";
                pragmas.ExecuteNonQuery();
            }

            // Acquire SQLite's write reservation before inspecting the migration version.
            // The process-local lock avoids needless contention in this host; the immediate
            // transaction also serializes initializers running in separate host processes.
            using var transaction = connection.BeginTransaction(deferred: false);
            using (var command = connection.CreateCommand())
            {
                command.Transaction = transaction;
                command.CommandText = """
                    CREATE TABLE IF NOT EXISTS schema_migrations (
                        version INTEGER PRIMARY KEY,
                        applied_utc TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS devices (
                        hostname TEXT PRIMARY KEY COLLATE NOCASE,
                        operating_system TEXT NOT NULL DEFAULT '',
                        ip_address TEXT NOT NULL DEFAULT '',
                        subnet TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'Unknown',
                        last_scan_utc TEXT NULL
                    );

                    CREATE TABLE IF NOT EXISTS audit_events (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        occurred_utc TEXT NOT NULL,
                        actor TEXT NOT NULL,
                        action TEXT NOT NULL,
                        outcome TEXT NOT NULL
                    );
                    """;
                command.ExecuteNonQuery();
            }

            long currentVersion;
            using (var version = connection.CreateCommand())
            {
                version.Transaction = transaction;
                version.CommandText = "SELECT COALESCE(MAX(version), 0) FROM schema_migrations;";
                currentVersion = Convert.ToInt64(version.ExecuteScalar(), System.Globalization.CultureInfo.InvariantCulture);
            }

            if (currentVersion < 1)
            {
                EnsureDeviceColumn(connection, transaction, "object_guid", "TEXT NOT NULL DEFAULT ''");
                EnsureDeviceColumn(connection, transaction, "distinguished_name", "TEXT NOT NULL DEFAULT ''");
                EnsureDeviceColumn(connection, transaction, "last_discovered_utc", "TEXT NULL");
                EnsureDeviceColumn(connection, transaction, "identity_status", "TEXT NOT NULL DEFAULT 'Unverified'");

                using var index = connection.CreateCommand();
                index.Transaction = transaction;
                index.CommandText = """
                    CREATE UNIQUE INDEX IF NOT EXISTS ux_devices_object_guid
                    ON devices(object_guid)
                    WHERE object_guid IS NOT NULL AND object_guid <> '';

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (1, $applied);
                    """;
                index.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                index.ExecuteNonQuery();
            }

            if (currentVersion < 2)
            {
                using var history = connection.CreateCommand();
                history.Transaction = transaction;
                history.CommandText = """
                    CREATE TABLE IF NOT EXISTS device_identity_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        hostname TEXT NOT NULL COLLATE NOCASE,
                        object_guid TEXT NOT NULL,
                        distinguished_name TEXT NOT NULL DEFAULT '',
                        operating_system TEXT NOT NULL DEFAULT '',
                        first_seen_utc TEXT NOT NULL,
                        last_seen_utc TEXT NOT NULL,
                        retired_utc TEXT NULL,
                        lifecycle_state TEXT NOT NULL CHECK (lifecycle_state IN ('Current', 'Retired'))
                    );

                    CREATE UNIQUE INDEX IF NOT EXISTS ux_identity_history_current_hostname
                    ON device_identity_history(hostname COLLATE NOCASE)
                    WHERE lifecycle_state = 'Current';

                    CREATE INDEX IF NOT EXISTS ix_identity_history_hostname
                    ON device_identity_history(hostname COLLATE NOCASE, first_seen_utc DESC);

                    INSERT INTO device_identity_history
                        (hostname, object_guid, distinguished_name, operating_system,
                         first_seen_utc, last_seen_utc, lifecycle_state)
                    SELECT hostname, object_guid, distinguished_name, operating_system,
                           COALESCE(last_discovered_utc, $applied),
                           COALESCE(last_discovered_utc, $applied), 'Current'
                    FROM devices
                    WHERE object_guid IS NOT NULL AND object_guid <> ''
                      AND NOT EXISTS (
                          SELECT 1 FROM device_identity_history h
                          WHERE h.hostname = devices.hostname COLLATE NOCASE
                            AND h.object_guid = devices.object_guid
                      );

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (2, $applied);
                    """;
                history.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                history.ExecuteNonQuery();
            }

            if (currentVersion < 3)
            {
                using var views = connection.CreateCommand();
                views.Transaction = transaction;
                views.CommandText = """
                    CREATE TABLE IF NOT EXISTS saved_inventory_views (
                        id TEXT PRIMARY KEY,
                        name TEXT NOT NULL COLLATE NOCASE,
                        owner TEXT NOT NULL COLLATE NOCASE,
                        search TEXT NOT NULL DEFAULT '',
                        operating_system TEXT NOT NULL DEFAULT '',
                        subnet TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT '',
                        identity_status TEXT NOT NULL DEFAULT '',
                        created_utc TEXT NOT NULL,
                        updated_utc TEXT NOT NULL,
                        UNIQUE(owner, name)
                    );

                    CREATE INDEX IF NOT EXISTS ix_saved_inventory_views_owner
                    ON saved_inventory_views(owner COLLATE NOCASE, name COLLATE NOCASE);

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (3, $applied);
                    """;
                views.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                views.ExecuteNonQuery();
            }

            if (currentVersion < 4)
            {
                using var jobs = connection.CreateCommand();
                jobs.Transaction = transaction;
                jobs.CommandText = """
                    CREATE TABLE IF NOT EXISTS manual_jobs (
                        id TEXT PRIMARY KEY,
                        job_type TEXT NOT NULL CHECK (job_type IN ('OnlineScan', 'OfflineScan', 'Deployment', 'Restart', 'PostRestartVerification')),
                        state TEXT NOT NULL CHECK (state IN ('Queued', 'Running', 'StopRequested', 'Done', 'Incomplete', 'Failed', 'Cancelled')),
                        requested_by TEXT NOT NULL,
                        created_utc TEXT NOT NULL,
                        started_utc TEXT NULL,
                        finished_utc TEXT NULL,
                        correlation_id TEXT NOT NULL,
                        outcome TEXT NOT NULL DEFAULT ''
                    );

                    CREATE TABLE IF NOT EXISTS manual_job_targets (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        job_id TEXT NOT NULL REFERENCES manual_jobs(id) ON DELETE CASCADE,
                        hostname TEXT NOT NULL COLLATE NOCASE,
                        ad_object_guid TEXT NOT NULL,
                        state TEXT NOT NULL CHECK (state IN ('Queued', 'Running', 'StopRequested', 'Done', 'Incomplete', 'Failed', 'Cancelled')),
                        created_utc TEXT NOT NULL,
                        started_utc TEXT NULL,
                        finished_utc TEXT NULL,
                        outcome TEXT NOT NULL DEFAULT '',
                        UNIQUE(job_id, hostname)
                    );

                    CREATE UNIQUE INDEX IF NOT EXISTS ux_manual_job_targets_active_hostname
                    ON manual_job_targets(hostname COLLATE NOCASE)
                    WHERE state IN ('Queued', 'Running', 'StopRequested');

                    CREATE INDEX IF NOT EXISTS ix_manual_jobs_created
                    ON manual_jobs(created_utc DESC);

                    CREATE INDEX IF NOT EXISTS ix_manual_job_targets_job
                    ON manual_job_targets(job_id, hostname COLLATE NOCASE);

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (4, $applied);
                    """;
                jobs.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                jobs.ExecuteNonQuery();
            }

            if (currentVersion < 5)
            {
                EnsureJobTargetColumn(connection, transaction, "progress_percent", "INTEGER NOT NULL DEFAULT 0 CHECK (progress_percent BETWEEN 0 AND 100)");
                EnsureJobTargetColumn(connection, transaction, "progress_message", "TEXT NOT NULL DEFAULT ''");

                using var versionFive = connection.CreateCommand();
                versionFive.Transaction = transaction;
                versionFive.CommandText = """
                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (5, $applied);
                    """;
                versionFive.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                versionFive.ExecuteNonQuery();
            }

            if (currentVersion < 6)
            {
                using var packages = connection.CreateCommand();
                packages.Transaction = transaction;
                packages.CommandText = """
                    CREATE TABLE IF NOT EXISTS package_artifacts (
                        id TEXT PRIMARY KEY,
                        file_name TEXT NOT NULL,
                        sha256 TEXT NOT NULL UNIQUE,
                        size_bytes INTEGER NOT NULL CHECK (size_bytes > 0),
                        package_extension TEXT NOT NULL,
                        stored_relative_path TEXT NOT NULL,
                        imported_by TEXT NOT NULL,
                        imported_utc TEXT NOT NULL,
                        signature_status TEXT NOT NULL CHECK (signature_status IN ('Pending', 'Verified', 'Rejected')),
                        signer_subject TEXT NOT NULL DEFAULT '',
                        signer_thumbprint TEXT NOT NULL DEFAULT '',
                        signature_checked_utc TEXT NULL
                    );

                    CREATE INDEX IF NOT EXISTS ix_package_artifacts_imported
                    ON package_artifacts(imported_utc DESC);

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (6, $applied);
                    """;
                packages.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                packages.ExecuteNonQuery();
            }

            if (currentVersion < 7)
            {
                EnsureDeviceColumn(connection, transaction, "operating_system_version", "TEXT NOT NULL DEFAULT ''");
                using var versionSeven = connection.CreateCommand();
                versionSeven.Transaction = transaction;
                versionSeven.CommandText = """
                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (7, $applied);
                    """;
                versionSeven.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                versionSeven.ExecuteNonQuery();
            }

            if (currentVersion < 8)
            {
                using var identityBaselines = connection.CreateCommand();
                identityBaselines.Transaction = transaction;
                identityBaselines.CommandText = """
                    CREATE TABLE IF NOT EXISTS endpoint_identity_baselines (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        hostname TEXT NOT NULL COLLATE NOCASE,
                        ad_object_guid TEXT NOT NULL,
                        hardware_uuid TEXT NOT NULL,
                        machine_guid TEXT NULL,
                        approved_by TEXT NOT NULL,
                        approved_utc TEXT NOT NULL,
                        retired_by TEXT NULL,
                        retired_utc TEXT NULL,
                        lifecycle_state TEXT NOT NULL CHECK (lifecycle_state IN ('Current', 'Retired'))
                    );

                    CREATE UNIQUE INDEX IF NOT EXISTS ux_endpoint_identity_current_hostname
                    ON endpoint_identity_baselines(hostname COLLATE NOCASE)
                    WHERE lifecycle_state = 'Current';

                    CREATE UNIQUE INDEX IF NOT EXISTS ux_endpoint_identity_current_ad_guid
                    ON endpoint_identity_baselines(ad_object_guid)
                    WHERE lifecycle_state = 'Current';

                    CREATE INDEX IF NOT EXISTS ix_endpoint_identity_history_hostname
                    ON endpoint_identity_baselines(hostname COLLATE NOCASE, approved_utc DESC);

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (8, $applied);
                    """;
                identityBaselines.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                identityBaselines.ExecuteNonQuery();
            }

            if (currentVersion < 9)
            {
                using var auditProtection = connection.CreateCommand();
                auditProtection.Transaction = transaction;
                auditProtection.CommandText = """
                    CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_update
                    BEFORE UPDATE ON audit_events
                    BEGIN
                        SELECT RAISE(ABORT, 'audit events are append-only');
                    END;

                    CREATE TRIGGER IF NOT EXISTS trg_audit_events_no_delete
                    BEFORE DELETE ON audit_events
                    BEGIN
                        SELECT RAISE(ABORT, 'audit events are append-only');
                    END;

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (9, $applied);
                    """;
                auditProtection.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                auditProtection.ExecuteNonQuery();
            }


            if (currentVersion < 10)
            {
                EnsurePackageArtifactColumn(connection, transaction, "os_trust_valid", "INTEGER NOT NULL DEFAULT 0 CHECK (os_trust_valid IN (0, 1))");
                EnsurePackageArtifactColumn(connection, transaction, "artifact_bytes_unchanged", "INTEGER NOT NULL DEFAULT 0 CHECK (artifact_bytes_unchanged IN (0, 1))");
                EnsurePackageArtifactColumn(connection, transaction, "publisher_policy_accepted", "INTEGER NOT NULL DEFAULT 0 CHECK (publisher_policy_accepted IN (0, 1))");

                using var packageTrustGuard = connection.CreateCommand();
                packageTrustGuard.Transaction = transaction;
                packageTrustGuard.CommandText = """
                    CREATE TRIGGER IF NOT EXISTS trg_package_artifacts_verified_requires_trust_insert
                    BEFORE INSERT ON package_artifacts
                    WHEN NEW.signature_status = 'Verified'
                     AND (NEW.os_trust_valid <> 1
                       OR NEW.artifact_bytes_unchanged <> 1
                       OR NEW.publisher_policy_accepted <> 1
                       OR NEW.signature_checked_utc IS NULL
                       OR length(NEW.signer_thumbprint) NOT IN (40, 64)
                       OR NEW.signer_thumbprint GLOB '*[^0-9A-Fa-f]*')
                    BEGIN
                        SELECT RAISE(ABORT, 'verified package requires complete trust and publisher evidence');
                    END;

                    CREATE TRIGGER IF NOT EXISTS trg_package_artifacts_verified_requires_trust_update
                    BEFORE UPDATE OF signature_status, os_trust_valid, artifact_bytes_unchanged,
                                     publisher_policy_accepted, signature_checked_utc, signer_thumbprint
                    ON package_artifacts
                    WHEN NEW.signature_status = 'Verified'
                     AND (NEW.os_trust_valid <> 1
                       OR NEW.artifact_bytes_unchanged <> 1
                       OR NEW.publisher_policy_accepted <> 1
                       OR NEW.signature_checked_utc IS NULL
                       OR length(NEW.signer_thumbprint) NOT IN (40, 64)
                       OR NEW.signer_thumbprint GLOB '*[^0-9A-Fa-f]*')
                    BEGIN
                        SELECT RAISE(ABORT, 'verified package requires complete trust and publisher evidence');
                    END;

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (10, $applied);
                    """;
                packageTrustGuard.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                packageTrustGuard.ExecuteNonQuery();
            }

            if (currentVersion < 11)
            {
                using var packageImmutability = connection.CreateCommand();
                packageImmutability.Transaction = transaction;
                packageImmutability.CommandText = """
                    CREATE TRIGGER IF NOT EXISTS trg_verified_package_artifacts_no_update
                    BEFORE UPDATE ON package_artifacts
                    WHEN OLD.signature_status = 'Verified'
                    BEGIN
                        SELECT RAISE(ABORT, 'verified package artifacts are immutable');
                    END;

                    CREATE TRIGGER IF NOT EXISTS trg_verified_package_artifacts_no_delete
                    BEFORE DELETE ON package_artifacts
                    WHEN OLD.signature_status = 'Verified'
                    BEGIN
                        SELECT RAISE(ABORT, 'verified package artifacts are immutable');
                    END;

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (11, $applied);
                    """;
                packageImmutability.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                packageImmutability.ExecuteNonQuery();
            }

            if (currentVersion < 12)
            {
                using var savedViewScanState = connection.CreateCommand();
                savedViewScanState.Transaction = transaction;
                savedViewScanState.CommandText = """
                    ALTER TABLE saved_inventory_views
                    ADD COLUMN scan_state TEXT NOT NULL DEFAULT '';

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (12, $applied);
                    """;
                savedViewScanState.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                savedViewScanState.ExecuteNonQuery();
            }

            if (currentVersion < 13)
            {
                using var savedViewScanAge = connection.CreateCommand();
                savedViewScanAge.Transaction = transaction;
                savedViewScanAge.CommandText = """
                    ALTER TABLE saved_inventory_views
                    ADD COLUMN scan_age TEXT NOT NULL DEFAULT '';

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (13, $applied);
                    """;
                savedViewScanAge.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                savedViewScanAge.ExecuteNonQuery();
            }

            if (currentVersion < 14)
            {
                EnsureDeviceColumn(connection, transaction, "role", "TEXT NOT NULL DEFAULT 'Unknown'");
                using var savedViewRole = connection.CreateCommand();
                savedViewRole.Transaction = transaction;
                savedViewRole.CommandText = """
                    ALTER TABLE saved_inventory_views
                    ADD COLUMN role TEXT NOT NULL DEFAULT '';

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (14, $applied);
                    """;
                savedViewRole.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                savedViewRole.ExecuteNonQuery();
            }

            if (currentVersion < 15)
            {
                using var lifecycleCatalog = connection.CreateCommand();
                lifecycleCatalog.Transaction = transaction;
                lifecycleCatalog.CommandText = """
                    CREATE TABLE IF NOT EXISTS lifecycle_sync_runs (
                        id TEXT PRIMARY KEY,
                        started_utc TEXT NOT NULL,
                        completed_utc TEXT NULL,
                        outcome TEXT NOT NULL CHECK (outcome IN ('Running', 'Succeeded', 'Failed', 'Cancelled')),
                        source_url TEXT NOT NULL,
                        sha256 TEXT NULL,
                        record_count INTEGER NULL,
                        windows_record_count INTEGER NULL,
                        snapshot_id TEXT NULL,
                        message TEXT NOT NULL DEFAULT ''
                    );

                    CREATE INDEX IF NOT EXISTS ix_lifecycle_sync_runs_started
                    ON lifecycle_sync_runs(started_utc DESC);

                    CREATE TABLE IF NOT EXISTS lifecycle_catalog_snapshots (
                        id TEXT PRIMARY KEY,
                        source_url TEXT NOT NULL,
                        retrieved_utc TEXT NOT NULL,
                        sha256 TEXT NOT NULL,
                        record_count INTEGER NOT NULL CHECK (record_count > 0),
                        windows_record_count INTEGER NOT NULL CHECK (windows_record_count > 0)
                    );

                    CREATE TABLE IF NOT EXISTS lifecycle_catalog_records (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        snapshot_id TEXT NOT NULL REFERENCES lifecycle_catalog_snapshots(id) ON DELETE CASCADE,
                        source_row INTEGER NOT NULL,
                        product_name TEXT NOT NULL,
                        edition TEXT NOT NULL DEFAULT '',
                        release TEXT NOT NULL DEFAULT '',
                        azure_feature TEXT NOT NULL DEFAULT '',
                        support_policy TEXT NOT NULL DEFAULT '',
                        start_date TEXT NULL,
                        mainstream_end_date TEXT NULL,
                        extended_end_date TEXT NULL,
                        retirement_date TEXT NULL,
                        release_start_date TEXT NULL,
                        release_end_date TEXT NULL,
                        docs_url TEXT NOT NULL DEFAULT ''
                    );

                    CREATE INDEX IF NOT EXISTS ix_lifecycle_catalog_product
                    ON lifecycle_catalog_records(snapshot_id, product_name COLLATE NOCASE, edition COLLATE NOCASE);

                    CREATE TABLE IF NOT EXISTS lifecycle_catalog_state (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        active_snapshot_id TEXT NULL REFERENCES lifecycle_catalog_snapshots(id)
                    );

                    INSERT OR IGNORE INTO lifecycle_catalog_state(id, active_snapshot_id) VALUES (1, NULL);

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (15, $applied);
                    """;
                lifecycleCatalog.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                lifecycleCatalog.ExecuteNonQuery();
            }

            if (currentVersion < 16)
            {
                using var savedViewBuildEditionLifecycle = connection.CreateCommand();
                savedViewBuildEditionLifecycle.Transaction = transaction;
                savedViewBuildEditionLifecycle.CommandText = """
                    ALTER TABLE saved_inventory_views ADD COLUMN build TEXT NOT NULL DEFAULT '';
                    ALTER TABLE saved_inventory_views ADD COLUMN edition TEXT NOT NULL DEFAULT '';
                    ALTER TABLE saved_inventory_views ADD COLUMN lifecycle_status TEXT NOT NULL DEFAULT '';

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (16, $applied);
                    """;
                savedViewBuildEditionLifecycle.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                savedViewBuildEditionLifecycle.ExecuteNonQuery();
            }


            if (currentVersion < 17)
            {
                using var endpointScanResults = connection.CreateCommand();
                endpointScanResults.Transaction = transaction;
                endpointScanResults.CommandText = """
                    CREATE TABLE IF NOT EXISTS endpoint_scan_results (
                        id TEXT PRIMARY KEY,
                        job_id TEXT NOT NULL REFERENCES manual_jobs(id),
                        hostname TEXT NOT NULL COLLATE NOCASE,
                        ad_object_guid TEXT NOT NULL,
                        identity_baseline_id INTEGER NOT NULL REFERENCES endpoint_identity_baselines(id),
                        lifecycle_snapshot_id TEXT NOT NULL REFERENCES lifecycle_catalog_snapshots(id),
                        scan_mode TEXT NOT NULL CHECK (scan_mode IN ('Online', 'Offline')),
                        collected_utc TEXT NOT NULL,
                        persisted_utc TEXT NOT NULL,
                        lifecycle_status TEXT NOT NULL,
                        lifecycle_support_end_date TEXT NULL,
                        lifecycle_message TEXT NOT NULL,
                        result_json TEXT NOT NULL CHECK (length(result_json) <= 1048576)
                    );

                    CREATE INDEX IF NOT EXISTS ix_endpoint_scan_results_target
                    ON endpoint_scan_results(hostname COLLATE NOCASE, collected_utc DESC);

                    CREATE INDEX IF NOT EXISTS ix_endpoint_scan_results_job
                    ON endpoint_scan_results(job_id, hostname COLLATE NOCASE);

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (17, $applied);
                    """;
                endpointScanResults.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                endpointScanResults.ExecuteNonQuery();
            }

            if (currentVersion < 18)
            {
                using var publisherAllowlist = connection.CreateCommand();
                publisherAllowlist.Transaction = transaction;
                publisherAllowlist.CommandText = """
                    CREATE TABLE IF NOT EXISTS publisher_allowlist (
                        id TEXT PRIMARY KEY,
                        thumbprint TEXT NOT NULL,
                        allowed_extensions TEXT NOT NULL,
                        added_by TEXT NOT NULL,
                        added_utc TEXT NOT NULL,
                        updated_by TEXT NOT NULL,
                        updated_utc TEXT NOT NULL,
                        revoked_utc TEXT NULL
                    );

                    CREATE UNIQUE INDEX IF NOT EXISTS ux_publisher_allowlist_active_thumbprint
                    ON publisher_allowlist(thumbprint COLLATE NOCASE)
                    WHERE revoked_utc IS NULL;

                    CREATE INDEX IF NOT EXISTS ix_publisher_allowlist_updated
                    ON publisher_allowlist(updated_utc DESC);

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (18, $applied);
                    """;
                publisherAllowlist.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                publisherAllowlist.ExecuteNonQuery();
            }

            if (currentVersion < 19)
            {
                using var packageRepositoryLifecycle = connection.CreateCommand();
                packageRepositoryLifecycle.Transaction = transaction;
                packageRepositoryLifecycle.CommandText = """
                    CREATE TABLE IF NOT EXISTS package_repository_operations (
                        id TEXT PRIMARY KEY,
                        operation_type TEXT NOT NULL CHECK (operation_type IN ('Upload', 'IntegrityVerification')),
                        artifact_sha256 TEXT NULL,
                        staging_relative_path TEXT NULL,
                        started_utc TEXT NOT NULL,
                        heartbeat_utc TEXT NOT NULL,
                        expires_utc TEXT NOT NULL,
                        state TEXT NOT NULL CHECK (state IN ('Active', 'Completed', 'Abandoned'))
                    );

                    CREATE INDEX IF NOT EXISTS ix_package_repository_operations_active
                    ON package_repository_operations(state, expires_utc);

                    CREATE INDEX IF NOT EXISTS ix_package_repository_operations_artifact
                    ON package_repository_operations(artifact_sha256, state, expires_utc);

                    CREATE INDEX IF NOT EXISTS ix_package_repository_operations_staging
                    ON package_repository_operations(staging_relative_path, state, expires_utc);

                    CREATE TABLE IF NOT EXISTS package_repository_cleanup_previews (
                        id TEXT PRIMARY KEY,
                        requested_by TEXT NOT NULL,
                        created_utc TEXT NOT NULL,
                        expires_utc TEXT NOT NULL,
                        candidates_json TEXT NOT NULL,
                        state TEXT NOT NULL CHECK (state IN ('Pending', 'Completed', 'Expired')),
                        completed_utc TEXT NULL,
                        result_json TEXT NULL
                    );

                    CREATE INDEX IF NOT EXISTS ix_package_repository_cleanup_previews_state
                    ON package_repository_cleanup_previews(state, expires_utc);

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (19, $applied);
                    """;
                packageRepositoryLifecycle.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                packageRepositoryLifecycle.ExecuteNonQuery();
            }


            if (currentVersion < 20)
            {
                using var deploymentRequests = connection.CreateCommand();
                deploymentRequests.Transaction = transaction;
                deploymentRequests.CommandText = """
                    CREATE TABLE IF NOT EXISTS deployment_requests (
                        id TEXT PRIMARY KEY,
                        package_artifact_id TEXT NOT NULL REFERENCES package_artifacts(id),
                        requested_by TEXT NOT NULL,
                        requested_utc TEXT NOT NULL,
                        state TEXT NOT NULL CHECK (state IN ('Blocked', 'PendingApproval', 'Approved', 'Rejected')),
                        targets_json TEXT NOT NULL,
                        updates_json TEXT NOT NULL,
                        blockers_json TEXT NOT NULL,
                        evidence_json TEXT NOT NULL,
                        reviewed_by TEXT NULL,
                        reviewed_utc TEXT NULL,
                        review_reason TEXT NULL
                    );

                    CREATE INDEX IF NOT EXISTS ix_deployment_requests_requested
                    ON deployment_requests(requested_utc DESC);

                    CREATE INDEX IF NOT EXISTS ix_deployment_requests_state
                    ON deployment_requests(state, requested_utc DESC);

                    CREATE TRIGGER IF NOT EXISTS trg_deployment_requests_immutable_evidence
                    BEFORE UPDATE OF package_artifact_id, requested_by, requested_utc,
                                     targets_json, updates_json, blockers_json, evidence_json
                    ON deployment_requests
                    BEGIN
                        SELECT RAISE(ABORT, 'deployment request evidence is immutable');
                    END;

                    CREATE TRIGGER IF NOT EXISTS trg_deployment_requests_terminal_review
                    BEFORE UPDATE OF state ON deployment_requests
                    WHEN NOT (OLD.state IN ('Blocked', 'PendingApproval')
                              AND NEW.state IN ('Approved', 'Rejected'))
                    BEGIN
                        SELECT RAISE(ABORT, 'invalid deployment request state transition');
                    END;

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (20, $applied);
                    """;
                deploymentRequests.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                deploymentRequests.ExecuteNonQuery();
            }


            if (currentVersion < 21)
            {
                using var deploymentRequestReviews = connection.CreateCommand();
                deploymentRequestReviews.Transaction = transaction;
                deploymentRequestReviews.CommandText = """
                    CREATE TABLE IF NOT EXISTS deployment_request_reviews (
                        id TEXT PRIMARY KEY,
                        deployment_request_id TEXT NOT NULL REFERENCES deployment_requests(id),
                        actor TEXT NOT NULL,
                        outcome TEXT NOT NULL CHECK (outcome IN (
                            'NeedsEvidence', 'RecommendHold', 'ConfirmBlocked', 'RecommendReassessment')),
                        message TEXT NOT NULL CHECK (length(message) BETWEEN 1 AND 1000),
                        suggested_action TEXT NULL CHECK (suggested_action IS NULL OR length(suggested_action) <= 500),
                        created_utc TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS ix_deployment_request_reviews_request
                    ON deployment_request_reviews(deployment_request_id, created_utc DESC);

                    CREATE TRIGGER IF NOT EXISTS trg_deployment_request_reviews_no_update
                    BEFORE UPDATE ON deployment_request_reviews
                    BEGIN
                        SELECT RAISE(ABORT, 'deployment request reviews are append-only');
                    END;

                    CREATE TRIGGER IF NOT EXISTS trg_deployment_request_reviews_no_delete
                    BEFORE DELETE ON deployment_request_reviews
                    BEGIN
                        SELECT RAISE(ABORT, 'deployment request reviews are append-only');
                    END;

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (21, $applied);
                    """;
                deploymentRequestReviews.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                deploymentRequestReviews.ExecuteNonQuery();
            }

            if (currentVersion < 22)
            {
                using var auditResource = connection.CreateCommand();
                auditResource.Transaction = transaction;
                auditResource.CommandText = """
                    ALTER TABLE audit_events ADD COLUMN resource TEXT NOT NULL DEFAULT '';
                    CREATE INDEX IF NOT EXISTS ix_audit_events_resource ON audit_events(resource, id DESC);
                    INSERT INTO schema_migrations(version, applied_utc) VALUES (22, $applied);
                    """;
                auditResource.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                auditResource.ExecuteNonQuery();
            }


            if (currentVersion < 23)
            {
                using var cleanupJournal = connection.CreateCommand();
                cleanupJournal.Transaction = transaction;
                cleanupJournal.CommandText = """
                    CREATE TABLE IF NOT EXISTS package_repository_cleanup_items (
                        preview_id TEXT NOT NULL REFERENCES package_repository_cleanup_previews(id),
                        relative_path TEXT NOT NULL,
                        kind TEXT NOT NULL CHECK (kind IN ('OrphanedContent', 'StagingOlderThan24Hours')),
                        state TEXT NOT NULL CHECK (state IN ('Pending', 'Deleting', 'Deleted', 'Preserved', 'AlreadyAbsent')),
                        updated_utc TEXT NOT NULL,
                        PRIMARY KEY (preview_id, relative_path)
                    );

                    CREATE INDEX IF NOT EXISTS ix_package_repository_cleanup_items_state
                    ON package_repository_cleanup_items(preview_id, state);

                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (23, $applied);
                    """;
                cleanupJournal.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                cleanupJournal.ExecuteNonQuery();
            }


            // PR #13 and PR #18 both historically claimed migration 24. Do not gate
            // either evidence schema on the recorded version: existing databases may
            // have version 24 (or 25) with only one table. Reconcile both schemas
            // transactionally on every startup; all DDL below is idempotent.
            using (var evidenceSchema = connection.CreateCommand())
            {
                evidenceSchema.Transaction = transaction;
                evidenceSchema.CommandText = """
                    CREATE TABLE IF NOT EXISTS package_applicability_evidence (
                        evidence_id TEXT PRIMARY KEY,
                        package_sha256 TEXT NOT NULL CHECK (length(package_sha256) = 64),
                        update_identity TEXT NOT NULL,
                        key_id TEXT NOT NULL,
                        payload_base64 TEXT NOT NULL,
                        signature_base64 TEXT NOT NULL,
                        retrieved_from TEXT NOT NULL,
                        payload_sha256 TEXT NOT NULL CHECK (length(payload_sha256) = 64),
                        record_hmac TEXT NOT NULL CHECK (length(record_hmac) = 64),
                        retrieved_utc TEXT NOT NULL,
                        expires_utc TEXT NOT NULL,
                        UNIQUE(evidence_id, package_sha256, update_identity)
                    );

                    CREATE INDEX IF NOT EXISTS ix_package_applicability_lookup
                    ON package_applicability_evidence(package_sha256, update_identity, retrieved_utc DESC);

                    CREATE TRIGGER IF NOT EXISTS trg_package_applicability_evidence_no_update
                    BEFORE UPDATE ON package_applicability_evidence
                    BEGIN
                        SELECT RAISE(ABORT, 'package applicability evidence is append-only');
                    END;

                    CREATE TRIGGER IF NOT EXISTS trg_package_applicability_evidence_no_delete
                    BEFORE DELETE ON package_applicability_evidence
                    BEGIN
                        SELECT RAISE(ABORT, 'package applicability evidence is append-only');
                    END;

                    CREATE TABLE IF NOT EXISTS package_signer_evidence (
                        id TEXT PRIMARY KEY,
                        artifact_id TEXT NOT NULL REFERENCES package_artifacts(id),
                        artifact_sha256 TEXT NOT NULL CHECK (length(artifact_sha256) = 64),
                        signer_certificate_sha256 TEXT NOT NULL CHECK (length(signer_certificate_sha256) = 64),
                        signer_subject TEXT NOT NULL,
                        signer_issuer TEXT NOT NULL,
                        signer_serial_number TEXT NOT NULL,
                        signer_not_before_utc TEXT NOT NULL,
                        signer_not_after_utc TEXT NOT NULL,
                        signature_kind TEXT NOT NULL CHECK (signature_kind IN ('EmbeddedAuthenticode', 'CatalogAuthenticode')),
                        verified_signature_index INTEGER NOT NULL CHECK (verified_signature_index >= 0),
                        windows_trust_result TEXT NOT NULL,
                        signer_certificate_chain_json TEXT NOT NULL DEFAULT '',
                        signer_chain_status_json TEXT NOT NULL DEFAULT '',
                        signer_certificate_chain_trusted INTEGER NOT NULL DEFAULT 0 CHECK (signer_certificate_chain_trusted IN (0, 1)),
                        revocation_policy TEXT NOT NULL,
                        captured_by TEXT NOT NULL,
                        captured_utc TEXT NOT NULL,
                        evidence_digest_sha256 TEXT NOT NULL CHECK (length(evidence_digest_sha256) = 64),
                        evidence_hmac_key_id TEXT NOT NULL DEFAULT '',
                        evidence_hmac_sha256 TEXT NOT NULL DEFAULT '',
                        UNIQUE(artifact_id)
                    );

                    CREATE INDEX IF NOT EXISTS ix_package_signer_evidence_artifact
                    ON package_signer_evidence(artifact_id, captured_utc DESC);

                    CREATE TRIGGER IF NOT EXISTS trg_package_signer_evidence_no_update
                    BEFORE UPDATE ON package_signer_evidence
                    BEGIN
                        SELECT RAISE(ABORT, 'package signer evidence is append-only');
                    END;

                    CREATE TRIGGER IF NOT EXISTS trg_package_signer_evidence_no_delete
                    BEFORE DELETE ON package_signer_evidence
                    BEGIN
                        SELECT RAISE(ABORT, 'package signer evidence is append-only');
                    END;
                    """;
                evidenceSchema.ExecuteNonQuery();
            }

            // Older signer-only v24 databases predate the HMAC columns. Add them
            // independently so an existing evidence table is upgraded in place.
            EnsureTableColumn(connection, transaction, "package_signer_evidence",
                "evidence_hmac_key_id", "TEXT NOT NULL DEFAULT ''");
            EnsureTableColumn(connection, transaction, "package_signer_evidence",
                "evidence_hmac_sha256", "TEXT NOT NULL DEFAULT ''");
            // Migration 27 binds persisted signer evidence to captured PKCS#7 chain status.
            // Legacy rows are deliberately marked untrusted until fresh verification rewrites evidence.
            EnsureTableColumn(connection, transaction, "package_signer_evidence",
                "signer_certificate_chain_json", "TEXT NOT NULL DEFAULT ''");
            EnsureTableColumn(connection, transaction, "package_signer_evidence",
                "signer_chain_status_json", "TEXT NOT NULL DEFAULT ''");
            EnsureTableColumn(connection, transaction, "package_signer_evidence",
                "signer_certificate_chain_trusted", "INTEGER NOT NULL DEFAULT 0 CHECK (signer_certificate_chain_trusted IN (0, 1))");

            using (var evidenceVersion = connection.CreateCommand())
            {
                evidenceVersion.Transaction = transaction;
                evidenceVersion.CommandText = """
                    INSERT OR IGNORE INTO schema_migrations(version, applied_utc)
                    VALUES (24, $applied);
                    INSERT OR IGNORE INTO schema_migrations(version, applied_utc)
                    VALUES (25, $applied);
                    INSERT OR IGNORE INTO schema_migrations(version, applied_utc)
                    VALUES (26, $applied);
                    INSERT OR IGNORE INTO schema_migrations(version, applied_utc)
                    VALUES (27, $applied);
                    """;
                evidenceVersion.Parameters.AddWithValue("$applied", DateTimeOffset.UtcNow.ToString("O"));
                evidenceVersion.ExecuteNonQuery();
            }

            transaction.Commit();
        }
    }


    private static void EnsureTableColumn(
        SqliteConnection connection, SqliteTransaction transaction, string table, string name, string definition)
    {
        // Table and column identifiers are private call-site constants, never user input.
        using var check = connection.CreateCommand();
        check.Transaction = transaction;
        check.CommandText = $"PRAGMA table_info({table});";
        using var reader = check.ExecuteReader();
        while (reader.Read())
        {
            if (string.Equals(reader.GetString(1), name, StringComparison.OrdinalIgnoreCase))
                return;
        }
        reader.Close();

        using var alter = connection.CreateCommand();
        alter.Transaction = transaction;
        alter.CommandText = $"ALTER TABLE {table} ADD COLUMN {name} {definition};";
        alter.ExecuteNonQuery();
    }

    private static void EnsureDeviceColumn(
        SqliteConnection connection, SqliteTransaction transaction, string name, string definition)
    {
        using var check = connection.CreateCommand();
        check.Transaction = transaction;
        check.CommandText = "PRAGMA table_info(devices);";
        using var reader = check.ExecuteReader();
        while (reader.Read())
        {
            if (string.Equals(reader.GetString(1), name, StringComparison.OrdinalIgnoreCase))
                return;
        }
        reader.Close();

        using var alter = connection.CreateCommand();
        alter.Transaction = transaction;
        alter.CommandText = $"ALTER TABLE devices ADD COLUMN {name} {definition};";
        alter.ExecuteNonQuery();
    }

    private static void EnsurePackageArtifactColumn(
        SqliteConnection connection, SqliteTransaction transaction, string name, string definition)
    {
        using var check = connection.CreateCommand();
        check.Transaction = transaction;
        check.CommandText = "PRAGMA table_info(package_artifacts);";
        using var reader = check.ExecuteReader();
        while (reader.Read())
        {
            if (string.Equals(reader.GetString(1), name, StringComparison.OrdinalIgnoreCase))
                return;
        }
        reader.Close();

        using var alter = connection.CreateCommand();
        alter.Transaction = transaction;
        alter.CommandText = $"ALTER TABLE package_artifacts ADD COLUMN {name} {definition};";
        alter.ExecuteNonQuery();
    }

    private static void EnsureJobTargetColumn(
        SqliteConnection connection, SqliteTransaction transaction, string name, string definition)
    {
        using var check = connection.CreateCommand();
        check.Transaction = transaction;
        check.CommandText = "PRAGMA table_info(manual_job_targets);";
        using var reader = check.ExecuteReader();
        while (reader.Read())
        {
            if (string.Equals(reader.GetString(1), name, StringComparison.OrdinalIgnoreCase))
                return;
        }
        reader.Close();

        using var alter = connection.CreateCommand();
        alter.Transaction = transaction;
        alter.CommandText = $"ALTER TABLE manual_job_targets ADD COLUMN {name} {definition};";
        alter.ExecuteNonQuery();
    }

}
