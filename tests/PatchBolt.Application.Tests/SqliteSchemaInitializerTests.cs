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
            using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path }.ToString()))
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

            using var migrated = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = path }.ToString());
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
                    (SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'device_identity_history');
                """;
            using var reader = verify.ExecuteReader();
            Assert.True(reader.Read());
            Assert.Equal(1, reader.GetInt32(0));
            Assert.Equal(1, reader.GetInt32(1));
            Assert.Equal(1, reader.GetInt32(2));
            Assert.Equal(1, reader.GetInt32(3));
            Assert.Equal(1, reader.GetInt32(4));
            Assert.Equal(1, reader.GetInt32(5));
            Assert.Equal(2, reader.GetInt32(6));
            Assert.Equal(1, reader.GetInt32(7));
        }
        finally
        {
            ClearDatabasePool(path);
            if (File.Exists(path)) File.Delete(path);
            if (File.Exists(path + "-wal")) File.Delete(path + "-wal");
            if (File.Exists(path + "-shm")) File.Delete(path + "-shm");
        }
    }

    private static void ClearDatabasePool(string path)
    {
        using var connection = new SqliteConnection(
            new SqliteConnectionStringBuilder { DataSource = path }.ToString());
        SqliteConnection.ClearPool(connection);
    }
}
