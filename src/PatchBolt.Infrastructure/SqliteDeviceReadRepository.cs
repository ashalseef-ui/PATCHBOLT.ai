using Microsoft.Data.Sqlite;
using PatchBolt.Application;
using PatchBolt.Core;

namespace PatchBolt.Infrastructure;

public sealed class SqliteDeviceReadRepository : IDeviceReadRepository
{
    private readonly string _connectionString;

    public SqliteDeviceReadRepository(string databasePath)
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
            CREATE TABLE IF NOT EXISTS audit_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                occurred_utc TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                outcome TEXT NOT NULL
            );
            """;
        command.ExecuteNonQuery();
        EnsureColumn(connection, "object_guid", "TEXT NOT NULL DEFAULT ''");
        EnsureColumn(connection, "distinguished_name", "TEXT NOT NULL DEFAULT ''");
        EnsureColumn(connection, "last_discovered_utc", "TEXT NULL");
        EnsureColumn(connection, "identity_status", "TEXT NOT NULL DEFAULT 'Unverified'");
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

    public async Task<IReadOnlyList<Device>> GetDevicesAsync(DeviceFilter? filter, CancellationToken cancellationToken)
    {
        var result = new List<Device>();
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT hostname, operating_system, ip_address, subnet, status, last_scan_utc,
                   object_guid, distinguished_name, last_discovered_utc, identity_status
            FROM devices
            WHERE
                ($search IS NULL OR
                    hostname LIKE $search ESCAPE '\' OR
                    operating_system LIKE $search ESCAPE '\' OR
                    ip_address LIKE $search ESCAPE '\' OR
                    subnet LIKE $search ESCAPE '\')
                AND ($operatingSystem IS NULL OR operating_system LIKE $operatingSystem ESCAPE '\')
                AND ($subnet IS NULL OR subnet LIKE $subnet ESCAPE '\')
                AND ($status IS NULL OR status LIKE $status ESCAPE '\')
                AND ($identityStatus IS NULL OR identity_status LIKE $identityStatus ESCAPE '\')
            ORDER BY hostname COLLATE NOCASE;
            """;
        AddContainsParameter(command, "$search", filter?.Search);
        AddContainsParameter(command, "$operatingSystem", filter?.OperatingSystem);
        AddContainsParameter(command, "$subnet", filter?.Subnet);
        AddContainsParameter(command, "$status", filter?.Status);
        AddContainsParameter(command, "$identityStatus", filter?.IdentityStatus);

        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            DateTimeOffset? scan = reader.IsDBNull(5)
                ? null
                : DateTimeOffset.Parse(reader.GetString(5), System.Globalization.CultureInfo.InvariantCulture);
            DateTimeOffset? discovered = reader.IsDBNull(8)
                ? null
                : DateTimeOffset.Parse(reader.GetString(8), System.Globalization.CultureInfo.InvariantCulture);
            result.Add(new Device(reader.GetString(0), reader.GetString(1), reader.GetString(2),
                reader.GetString(3), reader.GetString(4), scan, reader.GetString(6),
                reader.GetString(7), discovered, reader.GetString(9)));
        }
        return result;
    }

    private static void AddContainsParameter(SqliteCommand command, string name, string? value)
    {
        var normalized = string.IsNullOrWhiteSpace(value)
            ? null
            : $"%{value.Trim().Replace("\\", "\\\\", StringComparison.Ordinal)
                .Replace("%", "\\%", StringComparison.Ordinal)
                .Replace("_", "\\_", StringComparison.Ordinal)}%";
        command.Parameters.AddWithValue(name, (object?)normalized ?? DBNull.Value);
    }
}
