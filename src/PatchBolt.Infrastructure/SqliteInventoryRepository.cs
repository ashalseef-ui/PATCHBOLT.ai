using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

public sealed class SqliteInventoryRepository : IInventoryRepository
{
    private readonly string _connectionString;

    public SqliteInventoryRepository(string databasePath)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(databasePath))!);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            DefaultTimeout = 10
        }.ToString();
        Initialize();
    }

    private void Initialize()
    {
        using var connection = new SqliteConnection(_connectionString);
        connection.Open();
        using var command = connection.CreateCommand();
        command.CommandText = """
            PRAGMA journal_mode=WAL;
            PRAGMA busy_timeout=10000;
            CREATE TABLE IF NOT EXISTS devices (
                hostname TEXT PRIMARY KEY COLLATE NOCASE,
                operating_system TEXT NOT NULL DEFAULT '',
                ip_address TEXT NOT NULL DEFAULT '',
                subnet TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'Unknown',
                last_scan_utc TEXT NULL
            );
            """;
        command.ExecuteNonQuery();

        EnsureColumn(connection, "object_guid", "TEXT NOT NULL DEFAULT ''");
        EnsureColumn(connection, "distinguished_name", "TEXT NOT NULL DEFAULT ''");
        EnsureColumn(connection, "last_discovered_utc", "TEXT NULL");
        EnsureColumn(connection, "identity_status", "TEXT NOT NULL DEFAULT 'Unverified'");

        using var index = connection.CreateCommand();
        index.CommandText = """
            CREATE UNIQUE INDEX IF NOT EXISTS ux_devices_object_guid
            ON devices(object_guid)
            WHERE object_guid IS NOT NULL AND object_guid <> '';
            """;
        index.ExecuteNonQuery();
    }

    private static void EnsureColumn(SqliteConnection connection, string name, string definition)
    {
        using var check = connection.CreateCommand();
        check.CommandText = "PRAGMA table_info(devices);";
        using var reader = check.ExecuteReader();
        while (reader.Read())
            if (string.Equals(reader.GetString(1), name, StringComparison.OrdinalIgnoreCase))
                return;
        reader.Close();

        using var alter = connection.CreateCommand();
        alter.CommandText = $"ALTER TABLE devices ADD COLUMN {name} {definition};";
        alter.ExecuteNonQuery();
    }

    public async Task<InventoryImportResult> ImportAsync(
        IReadOnlyList<DiscoveredComputer> computers, CancellationToken cancellationToken)
    {
        var imported = 0;
        var updated = 0;
        var conflicts = new List<string>();

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);

        foreach (var computer in computers)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!Guid.TryParse(computer.ObjectGuid, out var parsedGuid) ||
                string.IsNullOrWhiteSpace(computer.Name) || computer.Name.Length > 63)
            {
                conflicts.Add("A selected directory object has an invalid name or object GUID.");
                continue;
            }

            var guid = parsedGuid.ToString("D");
            var existingGuid = await ScalarAsync(connection, transaction,
                "SELECT object_guid FROM devices WHERE hostname = $name COLLATE NOCASE;",
                cancellationToken, ("$name", computer.Name));
            var existingName = await ScalarAsync(connection, transaction,
                "SELECT hostname FROM devices WHERE object_guid = $guid;",
                cancellationToken, ("$guid", guid));

            if (existingGuid is not null && existingGuid.Length > 0 &&
                !string.Equals(existingGuid, guid, StringComparison.OrdinalIgnoreCase))
            {
                conflicts.Add($"{computer.Name}: hostname already belongs to a different AD object GUID.");
                continue;
            }

            if (existingName is not null &&
                !string.Equals(existingName, computer.Name, StringComparison.OrdinalIgnoreCase))
            {
                conflicts.Add($"{computer.Name}: AD object GUID is already associated with {existingName}.");
                continue;
            }

            var existed = existingGuid is not null;
            await using var command = connection.CreateCommand();
            command.Transaction = transaction;
            command.CommandText = """
                INSERT INTO devices
                    (hostname, operating_system, status, object_guid, distinguished_name,
                     last_discovered_utc, identity_status)
                VALUES
                    ($name, $os, 'Discovered', $guid, $dn, $discovered, 'AD identity matched')
                ON CONFLICT(hostname) DO UPDATE SET
                    operating_system = excluded.operating_system,
                    object_guid = excluded.object_guid,
                    distinguished_name = excluded.distinguished_name,
                    last_discovered_utc = excluded.last_discovered_utc,
                    identity_status = 'AD identity matched';
                """;
            command.Parameters.AddWithValue("$name", computer.Name);
            command.Parameters.AddWithValue("$os", computer.OperatingSystem ?? "");
            command.Parameters.AddWithValue("$guid", guid);
            command.Parameters.AddWithValue("$dn", computer.DistinguishedName ?? "");
            command.Parameters.AddWithValue("$discovered", DateTimeOffset.UtcNow.ToString("O"));
            await command.ExecuteNonQueryAsync(cancellationToken);

            if (existed) updated++; else imported++;
        }

        await transaction.CommitAsync(cancellationToken);
        return new InventoryImportResult(imported, updated, conflicts);
    }

    private static async Task<string?> ScalarAsync(
        SqliteConnection connection, System.Data.Common.DbTransaction transaction,
        string sql, CancellationToken cancellationToken, params (string Name, string Value)[] parameters)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = (SqliteTransaction)transaction;
        command.CommandText = sql;
        foreach (var (name, value) in parameters)
            command.Parameters.AddWithValue(name, value);
        var result = await command.ExecuteScalarAsync(cancellationToken);
        return result is null or DBNull ? null : Convert.ToString(result);
    }
}
