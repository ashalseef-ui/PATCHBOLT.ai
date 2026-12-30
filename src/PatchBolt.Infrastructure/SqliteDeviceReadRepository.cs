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
    }

    public async Task<IReadOnlyList<Device>> GetDevicesAsync(CancellationToken cancellationToken)
    {
        var result = new List<Device>();
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT hostname, operating_system, ip_address, subnet, status, last_scan_utc
            FROM devices ORDER BY hostname COLLATE NOCASE;
            """;
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            DateTimeOffset? scan = reader.IsDBNull(5)
                ? null
                : DateTimeOffset.Parse(reader.GetString(5), System.Globalization.CultureInfo.InvariantCulture);
            result.Add(new Device(reader.GetString(0), reader.GetString(1), reader.GetString(2),
                reader.GetString(3), reader.GetString(4), scan));
        }
        return result;
    }
}
