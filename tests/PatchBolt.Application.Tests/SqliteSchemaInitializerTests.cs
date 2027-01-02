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
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'deployment_requests'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'package_applicability_evidence');
                """;
            using var reader = verify.ExecuteReader();
            Assert.True(reader.Read());
            Assert.Equal(1, reader.GetInt32(0));
            Assert.Equal(1, reader.GetInt32(1));
            Assert.Equal(1, reader.GetInt32(2));
            Assert.Equal(24, reader.GetInt32(3));
            Assert.Equal(1, reader.GetInt32(4));
            Assert.Equal(1, reader.GetInt32(5));
            Assert.Equal(24, reader.GetInt32(6));
            Assert.Equal(1, reader.GetInt32(7));
            Assert.Equal(1, reader.GetInt32(8));
            Assert.Equal(1, reader.GetInt32(9));
            Assert.Equal(1, reader.GetInt32(10));
            Assert.Equal(1, reader.GetInt32(11));
            Assert.Equal(1, reader.GetInt32(12));
            Assert.Equal(1, reader.GetInt32(13));
            Assert.Equal(1, reader.GetInt32(14));
            Assert.Equal(24, reader.GetInt32(15));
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
            Assert.Equal(1, reader.GetInt32(26));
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
    public void Version_23_database_applies_applicability_evidence_migration_without_losing_history()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-schema-v23-{Guid.NewGuid():N}.db");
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
                    CREATE TABLE schema_migrations (
                        version INTEGER PRIMARY KEY,
                        applied_utc TEXT NOT NULL
                    );
                    INSERT INTO schema_migrations(version, applied_utc)
                    VALUES (23, '2027-01-01T00:00:00Z');
                    """;
                command.ExecuteNonQuery();
            }

            SqliteSchemaInitializer.Initialize(path);

            using var migrated = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadWrite, Cache = SqliteCacheMode.Shared
            }.ToString());
            migrated.Open();
            using var verify = migrated.CreateCommand();
            verify.CommandText = """
                SELECT
                    (SELECT MAX(version) FROM schema_migrations),
                    (SELECT COUNT(*) FROM schema_migrations WHERE version = 23),
                    (SELECT COUNT(*) FROM schema_migrations WHERE version = 24),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'package_applicability_evidence'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_package_applicability_evidence_no_update'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_package_applicability_evidence_no_delete');
                """;
            using var reader = verify.ExecuteReader();
            Assert.True(reader.Read());
            Assert.Equal(24, reader.GetInt32(0));
            Assert.Equal(1, reader.GetInt32(1));
            Assert.Equal(1, reader.GetInt32(2));
            Assert.Equal(1, reader.GetInt32(3));
            Assert.Equal(1, reader.GetInt32(4));
            Assert.Equal(1, reader.GetInt32(5));
        }
        finally
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared
            }.ToString());
            SqliteConnection.ClearPool(connection);
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { if (File.Exists(path + suffix)) File.Delete(path + suffix); }
                catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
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
            Assert.Equal(24, reader.GetInt32(2));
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
    public void Version_25_database_still_creates_applicability_evidence_after_signer_migration()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-schema-v24-applicability-{Guid.NewGuid():N}.db");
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
                    INSERT INTO schema_migrations(version, applied_utc) VALUES (25, '2027-01-02T00:00:00Z');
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
                SELECT
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'package_applicability_evidence'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'ix_package_applicability_lookup'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_package_applicability_evidence_no_update'),
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' AND name = 'trg_package_applicability_evidence_no_delete'),
                    (SELECT MAX(version) FROM schema_migrations);
                """;
            using var reader = verify.ExecuteReader();
            Assert.True(reader.Read());
            Assert.Equal(1, reader.GetInt32(0));
            Assert.Equal(1, reader.GetInt32(1));
            Assert.Equal(1, reader.GetInt32(2));
            Assert.Equal(1, reader.GetInt32(3));
            Assert.Equal(25, reader.GetInt32(4));
        }
        finally
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, Cache = SqliteCacheMode.Shared
            }.ToString());
            SqliteConnection.ClearPool(connection);
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { if (File.Exists(path + suffix)) File.Delete(path + suffix); }
                catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

}
