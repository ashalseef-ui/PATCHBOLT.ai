using Microsoft.Data.Sqlite;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class SqliteSchemaInitializerTests
{
    [Fact]
    public void Initialization_migrates_legacy_database_and_is_idempotent()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-schema-{Guid.NewGuid():N}.db");
        try
        {
            using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared, DefaultTimeout = 10 }.ToString()))
            {
                connection.Open();
                using var command = connection.CreateCommand();
                command.CommandText = """
                    CREATE TABLE devices (
                        hostname TEXT PRIMARY KEY COLLATE NOCASE,
                        operating_system TEXT NOT NULL DEFAULT '',
                        ip_address TEXT NOT NULL DEFAULT '',
                        subnet TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'Unknown',
                        last_scan_utc TEXT NULL
                    );
                    INSERT INTO devices(hostname, operating_system) VALUES ('LEGACY-PC', 'Windows 10');
                    """;
                command.ExecuteNonQuery();
            }

            SqliteSchemaInitializer.Initialize(path);
            SqliteSchemaInitializer.Initialize(path);

            using var migrated = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared, DefaultTimeout = 10 }.ToString());
            migrated.Open();
            using var verify = migrated.CreateCommand();
            verify.CommandText = """
                SELECT
                    (SELECT COUNT(*) FROM devices WHERE hostname = 'LEGACY-PC'),
                    (SELECT COUNT(*) FROM pragma_table_info('devices') WHERE name = 'object_guid'),
                    (SELECT COUNT(*) FROM pragma_table_info('devices') WHERE name = 'identity_status'),
                    (SELECT MAX(version) FROM schema_migrations),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'audit_events'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'ux_devices_object_guid'),
                    (SELECT MAX(version) FROM schema_migrations),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'device_identity_history'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'saved_inventory_views'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'manual_jobs'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'manual_job_targets'),
                    (SELECT COUNT(*) FROM pragma_table_info('manual_job_targets') WHERE name = 'progress_percent'),
                    (SELECT COUNT(*) FROM pragma_table_info('manual_job_targets') WHERE name = 'progress_message'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'package_artifacts'),
                    (SELECT COUNT(*) FROM pragma_table_info('devices') WHERE name = 'operating_system_version'),
                    (SELECT MAX(version) FROM schema_migrations),
                    (SELECT COUNT(*) FROM pragma_table_info('saved_inventory_views') WHERE name = 'scan_state'),
                    (SELECT COUNT(*) FROM pragma_table_info('saved_inventory_views') WHERE name = 'scan_age'),
                    (SELECT COUNT(*) FROM pragma_table_info('devices') WHERE name = 'role'),
                    (SELECT COUNT(*) FROM pragma_table_info('saved_inventory_views') WHERE name = 'role'),
                    (SELECT COUNT(*) FROM pragma_table_info('saved_inventory_views') WHERE name = 'build'),
                    (SELECT COUNT(*) FROM pragma_table_info('saved_inventory_views') WHERE name = 'edition'),
                    (SELECT COUNT(*) FROM pragma_table_info('saved_inventory_views') WHERE name = 'lifecycle_status'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'package_repository_operations'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'package_repository_cleanup_previews'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'deployment_requests');
                """;
            using var reader = verify.ExecuteReader();
            Assert.True(reader.Read());
            Assert.Equal(1, reader.GetInt32(0));
            Assert.Equal(1, reader.GetInt32(1));
            Assert.Equal(1, reader.GetInt32(2));
            Assert.Equal(27, reader.GetInt32(3));
            Assert.Equal(1, reader.GetInt32(4));
            Assert.Equal(1, reader.GetInt32(5));
            Assert.Equal(27, reader.GetInt32(6));
            Assert.Equal(1, reader.GetInt32(7));
            Assert.Equal(1, reader.GetInt32(8));
            Assert.Equal(1, reader.GetInt32(9));
            Assert.Equal(1, reader.GetInt32(10));
            Assert.Equal(1, reader.GetInt32(11));
            Assert.Equal(1, reader.GetInt32(12));
            Assert.Equal(1, reader.GetInt32(13));
            Assert.Equal(1, reader.GetInt32(14));
            Assert.Equal(27, reader.GetInt32(15));
            Assert.Equal(1, reader.GetInt32(16));
            Assert.Equal(1, reader.GetInt32(17));
            Assert.Equal(1, reader.GetInt32(18));
            Assert.Equal(1, reader.GetInt32(19));
            Assert.Equal(1, reader.GetInt32(20));
            Assert.Equal(1, reader.GetInt32(21));
            Assert.Equal(1, reader.GetInt32(22));
            Assert.Equal(1, reader.GetInt32(23));
            Assert.Equal(1, reader.GetInt32(24));
            Assert.Equal(1, reader.GetInt32(25));
        }
        finally
        {
            ClearDatabasePool(path);
            try { if (File.Exists(path)) File.Delete(path); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            try { if (File.Exists(path + "-wal")) File.Delete(path + "-wal"); } catch (IOException) { } catch (UnauthorizedAccessException) { }
            try { if (File.Exists(path + "-shm")) File.Delete(path + "-shm"); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private static void ClearDatabasePool(string path)
    {
        using var connection = new SqliteConnection(
            new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared, DefaultTimeout = 10 }.ToString());
        SqliteConnection.ClearPool(connection);
    }
    [Fact]
    public void Version_one_database_backfills_current_identity_history()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-schema-v1-{Guid.NewGuid():N}.db");
        try
        {
            using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared, DefaultTimeout = 10 }.ToString()))
            {
                connection.Open();
                using var command = connection.CreateCommand();
                command.CommandText = """
                    CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_utc TEXT NOT NULL);
                    INSERT INTO schema_migrations(version, applied_utc) VALUES (1, '2026-12-01T00:00:00Z');
                    CREATE TABLE devices (
                        hostname TEXT PRIMARY KEY COLLATE NOCASE,
                        operating_system TEXT NOT NULL DEFAULT '',
                        ip_address TEXT NOT NULL DEFAULT '',
                        subnet TEXT NOT NULL DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'Unknown',
                        last_scan_utc TEXT NULL,
                        object_guid TEXT NOT NULL DEFAULT '',
                        distinguished_name TEXT NOT NULL DEFAULT '',
                        last_discovered_utc TEXT NULL,
                        identity_status TEXT NOT NULL DEFAULT 'Unverified'
                    );
                    INSERT INTO devices(hostname, operating_system, object_guid, distinguished_name, last_discovered_utc)
                    VALUES ('MIGRATED-PC', 'Windows 11', '11111111-1111-1111-1111-111111111111',
                            'CN=MIGRATED-PC,DC=example,DC=test', '2026-12-20T00:00:00Z');
                    """;
                command.ExecuteNonQuery();
            }

            SqliteSchemaInitializer.Initialize(path);
            using var migrated = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared, DefaultTimeout = 10 }.ToString());
            migrated.Open();
            using var verify = migrated.CreateCommand();
            verify.CommandText = """
                SELECT lifecycle_state, object_guid, first_seen_utc, last_seen_utc
                FROM device_identity_history WHERE hostname = 'MIGRATED-PC';
                """;
            using var reader = verify.ExecuteReader();
            Assert.True(reader.Read());
            Assert.Equal("Current", reader.GetString(0));
            Assert.Equal("11111111-1111-1111-1111-111111111111", reader.GetString(1));
            Assert.Equal("2026-12-20T00:00:00Z", reader.GetString(2));
            Assert.Equal("2026-12-20T00:00:00Z", reader.GetString(3));
        }
        finally
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared, DefaultTimeout = 10 }.ToString());
            SqliteConnection.ClearPool(connection);
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { if (File.Exists(path + suffix)) File.Delete(path + suffix); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void Audit_events_reject_updates_and_deletes_after_migration()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-audit-append-only-{Guid.NewGuid():N}.db");
        try
        {
            SqliteSchemaInitializer.Initialize(path);
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Cache = SqliteCacheMode.Shared,
                DefaultTimeout = 10
            }.ToString());
            connection.Open();

            using (var insert = connection.CreateCommand())
            {
                insert.CommandText = """
                    INSERT INTO audit_events(occurred_utc, actor, action, outcome)
                    VALUES ('2026-12-31T00:00:00Z', 'test', 'test-action', 'recorded');
                    """;
                insert.ExecuteNonQuery();
            }

            using (var update = connection.CreateCommand())
            {
                update.CommandText = "UPDATE audit_events SET outcome = 'changed' WHERE actor = 'test';";
                Assert.Throws<SqliteException>(() => update.ExecuteNonQuery());
            }

            using (var delete = connection.CreateCommand())
            {
                delete.CommandText = "DELETE FROM audit_events WHERE actor = 'test';";
                Assert.Throws<SqliteException>(() => delete.ExecuteNonQuery());
            }

            using var verify = connection.CreateCommand();
            verify.CommandText = """
                SELECT COUNT(*), MIN(outcome),
                       (SELECT MAX(version) FROM schema_migrations)
                FROM audit_events WHERE actor = 'test';
                """;
            using var reader = verify.ExecuteReader();
            Assert.True(reader.Read());
            Assert.Equal(1, reader.GetInt32(0));
            Assert.Equal("recorded", reader.GetString(1));
            Assert.Equal(27, reader.GetInt32(2));
        }
        finally
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Cache = SqliteCacheMode.Shared,
                DefaultTimeout = 10
            }.ToString());
            SqliteConnection.ClearPool(connection);
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { if (File.Exists(path + suffix)) File.Delete(path + suffix); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }


    [Fact]
    public void Evidence_schema_reconciliation_preserves_populated_data_in_both_v24_and_v25_migration_orders_and_v23()
    {
        AssertEvidenceSchemaReconciles("applicability-only");
        AssertEvidenceSchemaReconciles("signer-only");
        AssertEvidenceSchemaReconciles("applicability-only-v25");
        AssertEvidenceSchemaReconciles("signer-only-v25");
        AssertEvidenceSchemaReconciles("both");
        AssertEvidenceSchemaReconciles("v23");
    }

    private static void AssertEvidenceSchemaReconciles(string legacyState)
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-evidence-migration-{Guid.NewGuid():N}.db");
        try
        {
            SqliteSchemaInitializer.Initialize(path);
            using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared, DefaultTimeout = 10
            }.ToString()))
            {
                connection.Open();
                using var command = connection.CreateCommand();
                if (legacyState == "applicability-only")
                {
                    command.CommandText = """
                        INSERT INTO package_applicability_evidence
                            (evidence_id, package_sha256, update_identity, key_id, payload_base64,
                             signature_base64, retrieved_from, payload_sha256, record_hmac, retrieved_utc, expires_utc)
                        VALUES ('app-evidence', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                                'KB9999999:1', 'test-key', 'cGF5bG9hZA==', 'c2lnbmF0dXJl',
                                'https://updates.example.test', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                                'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
                                '2027-01-01T00:00:00Z', '2027-01-02T00:00:00Z');
                        DROP TABLE package_signer_evidence;
                        DELETE FROM schema_migrations WHERE version > 24;
                        """;
                }
                else if (legacyState == "signer-only")
                {
                    command.CommandText = """
                        INSERT INTO package_artifacts
                            (id, file_name, sha256, size_bytes, package_extension, stored_relative_path,
                             imported_by, imported_utc, signature_status)
                        VALUES ('artifact-1', 'fixture.msi',
                                'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
                                1, '.msi', 'fixture.msi', 'test-admin', '2027-01-01T00:00:00Z', 'Pending');
                        INSERT INTO package_signer_evidence
                            (id, artifact_id, artifact_sha256, signer_certificate_sha256, signer_subject,
                             signer_issuer, signer_serial_number, signer_not_before_utc, signer_not_after_utc,
                             signature_kind, verified_signature_index, windows_trust_result, revocation_policy,
                             captured_by, captured_utc, evidence_digest_sha256)
                        VALUES ('signer-evidence', 'artifact-1',
                                'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                                'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                                'CN=Patch Publisher', 'CN=Test CA', '01', '2026-01-01T00:00:00Z',
                                '2028-01-01T00:00:00Z', 'EmbeddedAuthenticode', 0, 'Trusted',
                                'Online', 'test-admin', '2027-01-01T00:00:00Z',
                                'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc');
                        DROP TABLE package_applicability_evidence;
                        DROP TRIGGER trg_package_signer_evidence_no_update;
                        DROP TRIGGER trg_package_signer_evidence_no_delete;
                        ALTER TABLE package_signer_evidence DROP COLUMN evidence_hmac_key_id;
                        ALTER TABLE package_signer_evidence DROP COLUMN evidence_hmac_sha256;
                        DELETE FROM schema_migrations WHERE version > 24;
                        """;
                }
                else if (legacyState == "applicability-only-v25")
                {
                    command.CommandText = """
                        INSERT INTO package_applicability_evidence
                            (evidence_id, package_sha256, update_identity, key_id, payload_base64,
                             signature_base64, retrieved_from, payload_sha256, record_hmac, retrieved_utc, expires_utc)
                        VALUES ('app-evidence', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                                'KB9999999:1', 'test-key', 'cGF5bG9hZA==', 'c2lnbmF0dXJl',
                                'https://updates.example.test', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                                'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
                                '2027-01-01T00:00:00Z', '2027-01-02T00:00:00Z');
                        DROP TABLE package_signer_evidence;
                        DELETE FROM schema_migrations WHERE version > 25;
                        """;
                }
                else if (legacyState == "signer-only-v25")
                {
                    command.CommandText = """
                        INSERT INTO package_artifacts
                            (id, file_name, sha256, size_bytes, package_extension, stored_relative_path,
                             imported_by, imported_utc, signature_status)
                        VALUES ('artifact-1', 'fixture.msi',
                                'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
                                1, '.msi', 'fixture.msi', 'test-admin', '2027-01-01T00:00:00Z', 'Pending');
                        INSERT INTO package_signer_evidence
                            (id, artifact_id, artifact_sha256, signer_certificate_sha256, signer_subject,
                             signer_issuer, signer_serial_number, signer_not_before_utc, signer_not_after_utc,
                             signature_kind, verified_signature_index, windows_trust_result, revocation_policy,
                             captured_by, captured_utc, evidence_digest_sha256)
                        VALUES ('signer-evidence', 'artifact-1',
                                'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                                'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                                'CN=Patch Publisher', 'CN=Test CA', '01', '2026-01-01T00:00:00Z',
                                '2028-01-01T00:00:00Z', 'EmbeddedAuthenticode', 0, 'Trusted',
                                'Online', 'test-admin', '2027-01-01T00:00:00Z',
                                'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc');
                        DROP TABLE package_applicability_evidence;
                        DELETE FROM schema_migrations WHERE version > 25;
                        """;
                }
                else if (legacyState == "both")
                {
                    command.CommandText = """
                        INSERT INTO package_artifacts
                            (id, file_name, sha256, size_bytes, package_extension, stored_relative_path,
                             imported_by, imported_utc, signature_status)
                        VALUES ('artifact-1', 'fixture.msi',
                                'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
                                1, '.msi', 'fixture.msi', 'test-admin', '2027-01-01T00:00:00Z', 'Pending');
                        INSERT INTO package_applicability_evidence
                            (evidence_id, package_sha256, update_identity, key_id, payload_base64,
                             signature_base64, retrieved_from, payload_sha256, record_hmac, retrieved_utc, expires_utc)
                        VALUES ('app-evidence', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                                'KB9999999:1', 'test-key', 'cGF5bG9hZA==', 'c2lnbmF0dXJl',
                                'https://updates.example.test', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                                'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
                                '2027-01-01T00:00:00Z', '2027-01-02T00:00:00Z');
                        INSERT INTO package_signer_evidence
                            (id, artifact_id, artifact_sha256, signer_certificate_sha256, signer_subject,
                             signer_issuer, signer_serial_number, signer_not_before_utc, signer_not_after_utc,
                             signature_kind, verified_signature_index, windows_trust_result, revocation_policy,
                             captured_by, captured_utc, evidence_digest_sha256)
                        VALUES ('signer-evidence', 'artifact-1',
                                'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                                'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                                'CN=Patch Publisher', 'CN=Test CA', '01', '2026-01-01T00:00:00Z',
                                '2028-01-01T00:00:00Z', 'EmbeddedAuthenticode', 0, 'Trusted',
                                'Online', 'test-admin', '2027-01-01T00:00:00Z',
                                'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc');
                        DELETE FROM schema_migrations WHERE version >= 24;
                        """;
                }
                else
                {
                    command.CommandText = """
                        DROP TABLE package_applicability_evidence;
                        DROP TABLE package_signer_evidence;
                        DELETE FROM schema_migrations WHERE version >= 24;
                        """;
                }
                command.ExecuteNonQuery();
            }

            // First initialization repairs the legacy one-table state. Then
            // populate the other evidence table and initialize again. This exercises
            // both applicability-first and signer-first migration orders against
            // retained, populated evidence rather than only empty schemas.
            SqliteSchemaInitializer.Initialize(path);
            if (legacyState is "applicability-only" or "applicability-only-v25")
            {
                using var secondConnection = new SqliteConnection(new SqliteConnectionStringBuilder
                {
                    DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared, DefaultTimeout = 10
                }.ToString());
                secondConnection.Open();
                using var second = secondConnection.CreateCommand();
                second.CommandText = """
                    INSERT INTO package_artifacts
                        (id, file_name, sha256, size_bytes, package_extension, stored_relative_path,
                         imported_by, imported_utc, signature_status)
                    VALUES ('artifact-1', 'fixture.msi',
                            'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
                            1, '.msi', 'fixture.msi', 'test-admin', '2027-01-01T00:00:00Z', 'Pending');
                    INSERT INTO package_signer_evidence
                        (id, artifact_id, artifact_sha256, signer_certificate_sha256, signer_subject,
                         signer_issuer, signer_serial_number, signer_not_before_utc, signer_not_after_utc,
                         signature_kind, verified_signature_index, windows_trust_result, revocation_policy,
                         captured_by, captured_utc, evidence_digest_sha256)
                    VALUES ('signer-evidence', 'artifact-1',
                            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                            'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                            'CN=Patch Publisher', 'CN=Test CA', '01', '2026-01-01T00:00:00Z',
                            '2028-01-01T00:00:00Z', 'EmbeddedAuthenticode', 0, 'Trusted',
                            'Online', 'test-admin', '2027-01-01T00:00:00Z',
                            'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc');
                    """;
                second.ExecuteNonQuery();
            }
            else if (legacyState is "signer-only" or "signer-only-v25")
            {
                using var secondConnection = new SqliteConnection(new SqliteConnectionStringBuilder
                {
                    DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared, DefaultTimeout = 10
                }.ToString());
                secondConnection.Open();
                using var second = secondConnection.CreateCommand();
                second.CommandText = """
                    INSERT INTO package_applicability_evidence
                        (evidence_id, package_sha256, update_identity, key_id, payload_base64,
                         signature_base64, retrieved_from, payload_sha256, record_hmac, retrieved_utc, expires_utc)
                    VALUES ('app-evidence', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
                            'KB9999999:1', 'test-key', 'cGF5bG9hZA==', 'c2lnbmF0dXJl',
                            'https://updates.example.test', 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
                            'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
                            '2027-01-01T00:00:00Z', '2027-01-02T00:00:00Z');
                    """;
                second.ExecuteNonQuery();
            }
            SqliteSchemaInitializer.Initialize(path);

            using var verifyConnection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared, DefaultTimeout = 10
            }.ToString());
            verifyConnection.Open();
            using var verify = verifyConnection.CreateCommand();
            verify.CommandText = """
                SELECT
                    (SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='package_applicability_evidence'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name='package_signer_evidence'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='ix_package_applicability_lookup'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name='ix_package_signer_evidence_artifact'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name='trg_package_applicability_evidence_no_update'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name='trg_package_applicability_evidence_no_delete'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name='trg_package_signer_evidence_no_update'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name='trg_package_signer_evidence_no_delete'),
                    (SELECT COUNT(*) FROM pragma_table_info('package_signer_evidence') WHERE name='evidence_hmac_key_id'),
                    (SELECT COUNT(*) FROM pragma_table_info('package_signer_evidence') WHERE name='evidence_hmac_sha256'),
                    (SELECT MAX(version) FROM schema_migrations),
                    (SELECT COUNT(*) FROM package_applicability_evidence WHERE evidence_id='app-evidence'),
                    (SELECT COUNT(*) FROM package_signer_evidence WHERE id='signer-evidence');
                """;
            using var reader = verify.ExecuteReader();
            Assert.True(reader.Read());
            for (var i = 0; i < 10; i++)
                Assert.Equal(1, reader.GetInt32(i));
            Assert.Equal(27, reader.GetInt32(10));
            Assert.Equal(legacyState is "applicability-only" or "signer-only" or "applicability-only-v25" or "signer-only-v25" or "both" ? 1 : 0, reader.GetInt32(11));
            Assert.Equal(legacyState is "applicability-only" or "signer-only" or "applicability-only-v25" or "signer-only-v25" or "both" ? 1 : 0, reader.GetInt32(12));
        }
        finally
        {
            ClearDatabasePool(path);
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { if (File.Exists(path + suffix)) File.Delete(path + suffix); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }



    [Fact]
    public void Version_26_database_adds_chain_columns_and_marks_legacy_evidence_untrusted()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-schema-v26-chain-{Guid.NewGuid():N}.db");
        try
        {
            using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared
            }.ToString()))
            {
                connection.Open();
                using var command = connection.CreateCommand();
                command.CommandText = """
                    CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, applied_utc TEXT NOT NULL);
                    INSERT INTO schema_migrations(version, applied_utc) VALUES (26, '2027-01-02T00:00:00Z');
                    CREATE TABLE package_signer_evidence (
                        id TEXT PRIMARY KEY,
                        artifact_id TEXT NOT NULL,
                        artifact_sha256 TEXT NOT NULL,
                        signer_certificate_sha256 TEXT NOT NULL,
                        signer_subject TEXT NOT NULL,
                        signer_issuer TEXT NOT NULL,
                        signer_serial_number TEXT NOT NULL,
                        signer_not_before_utc TEXT NOT NULL,
                        signer_not_after_utc TEXT NOT NULL,
                        signature_kind TEXT NOT NULL,
                        verified_signature_index INTEGER NOT NULL,
                        windows_trust_result TEXT NOT NULL,
                        revocation_policy TEXT NOT NULL,
                        captured_by TEXT NOT NULL,
                        captured_utc TEXT NOT NULL,
                        evidence_digest_sha256 TEXT NOT NULL,
                        evidence_hmac_key_id TEXT NOT NULL DEFAULT '',
                        evidence_hmac_sha256 TEXT NOT NULL DEFAULT ''
                    );
                    INSERT INTO package_signer_evidence(
                        id, artifact_id, artifact_sha256, signer_certificate_sha256, signer_subject,
                        signer_issuer, signer_serial_number, signer_not_before_utc, signer_not_after_utc,
                        signature_kind, verified_signature_index, windows_trust_result, revocation_policy,
                        captured_by, captured_utc, evidence_digest_sha256, evidence_hmac_key_id, evidence_hmac_sha256)
                    VALUES ('evidence-1', 'artifact-1', 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
                        'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB', 'CN=Legacy', 'CN=Issuer',
                        '01', '2026-01-01T00:00:00Z', '2028-01-01T00:00:00Z', 'EmbeddedAuthenticode', 0,
                        'AuthenticodeTrusted', 'WinTrust revocation', 'legacy', '2027-01-02T00:00:00Z',
                        'CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC', 'key-1',
                        'DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD');
                    """;
                command.ExecuteNonQuery();
            }

            SqliteSchemaInitializer.Initialize(path);
            using var migrated = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadOnly, Cache = SqliteCacheMode.Shared
            }.ToString());
            migrated.Open();
            using var verify = migrated.CreateCommand();
            verify.CommandText = """
                SELECT signer_certificate_chain_json, signer_chain_status_json,
                       signer_certificate_chain_trusted,
                       (SELECT MAX(version) FROM schema_migrations)
                FROM package_signer_evidence WHERE id = 'evidence-1';
                """;
            using var reader = verify.ExecuteReader();
            Assert.True(reader.Read());
            Assert.Equal(string.Empty, reader.GetString(0));
            Assert.Equal(string.Empty, reader.GetString(1));
            Assert.Equal(0, reader.GetInt32(2));
            Assert.Equal(27, reader.GetInt32(3));
        }
        finally
        {
            ClearDatabasePool(path);
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { if (File.Exists(path + suffix)) File.Delete(path + suffix); }
                catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

}
