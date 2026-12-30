using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

public sealed class SqliteDeviceIdentityHistoryReadRepository : IDeviceIdentityHistoryReadRepository
{
    private readonly string _connectionString;

    public SqliteDeviceIdentityHistoryReadRepository(string databasePath)
    {
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            DefaultTimeout = 10
        }.ToString();
        SqliteSchemaInitializer.Initialize(databasePath);
    }

    public async Task<IReadOnlyList<DeviceIdentityHistoryEntry>> GetByHostnameAsync(
        string hostname, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(hostname) || hostname.Length > 63)
            throw new ArgumentException("A valid hostname is required.", nameof(hostname));

        var entries = new List<DeviceIdentityHistoryEntry>();
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, hostname, object_guid, distinguished_name, operating_system,
                   first_seen_utc, last_seen_utc, retired_utc, lifecycle_state
            FROM device_identity_history
            WHERE hostname = $hostname COLLATE NOCASE
            ORDER BY first_seen_utc DESC, id DESC
            LIMIT 100;
            """;
        command.Parameters.AddWithValue("$hostname", hostname.Trim());
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            entries.Add(new DeviceIdentityHistoryEntry(
                reader.GetInt64(0),
                reader.GetString(1),
                reader.GetString(2),
                reader.GetString(3),
                reader.GetString(4),
                DateTimeOffset.Parse(reader.GetString(5), System.Globalization.CultureInfo.InvariantCulture),
                DateTimeOffset.Parse(reader.GetString(6), System.Globalization.CultureInfo.InvariantCulture),
                reader.IsDBNull(7) ? null : DateTimeOffset.Parse(reader.GetString(7), System.Globalization.CultureInfo.InvariantCulture),
                reader.GetString(8)));
        }
        return entries;
    }
}
