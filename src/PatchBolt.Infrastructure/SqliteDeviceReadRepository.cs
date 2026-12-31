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
        SqliteSchemaInitializer.Initialize(databasePath);
    }

    public async Task<IReadOnlyList<Device>> GetDevicesAsync(DeviceFilter? filter, CancellationToken cancellationToken)
    {
        var result = new List<Device>();
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT hostname, operating_system, ip_address, subnet, status, last_scan_utc,
                   object_guid, distinguished_name, last_discovered_utc, identity_status, operating_system_version, role
            FROM devices
            WHERE
                ($search IS NULL OR
                    hostname LIKE $search ESCAPE '\' OR
                    operating_system LIKE $search ESCAPE '\' OR
                    operating_system_version LIKE $search ESCAPE '\' OR
                    ip_address LIKE $search ESCAPE '\' OR
                    subnet LIKE $search ESCAPE '\')
                AND ($operatingSystem IS NULL OR operating_system LIKE $operatingSystem ESCAPE '\' OR operating_system_version LIKE $operatingSystem ESCAPE '\')
                AND ($subnet IS NULL OR subnet LIKE $subnet ESCAPE '\')
                AND ($status IS NULL OR status LIKE $status ESCAPE '\')
                AND ($identityStatus IS NULL OR identity_status LIKE $identityStatus ESCAPE '\')
                AND ($role IS NULL OR role = $role COLLATE NOCASE)
                AND ($build IS NULL OR operating_system_version LIKE $build ESCAPE '\\')
                AND ($edition IS NULL OR operating_system LIKE $edition ESCAPE '\\')
                AND ($scanState IS NULL
                    OR (lower($scanState) = 'scanned' AND last_scan_utc IS NOT NULL)
                    OR (lower($scanState) = 'never scanned' AND last_scan_utc IS NULL))
                AND ($scanAge IS NULL
                    OR (lower($scanAge) = 'last 24 hours' AND datetime(last_scan_utc) >= datetime('now', '-24 hours'))
                    OR (lower($scanAge) = 'last 7 days' AND datetime(last_scan_utc) >= datetime('now', '-7 days'))
                    OR (lower($scanAge) = 'last 30 days' AND datetime(last_scan_utc) >= datetime('now', '-30 days'))
                    OR (lower($scanAge) = 'older than 30 days' AND last_scan_utc IS NOT NULL AND datetime(last_scan_utc) < datetime('now', '-30 days')))
            ORDER BY hostname COLLATE NOCASE;
            """;
        AddContainsParameter(command, "$search", filter?.Search);
        AddContainsParameter(command, "$operatingSystem", filter?.OperatingSystem);
        AddContainsParameter(command, "$subnet", filter?.Subnet);
        AddContainsParameter(command, "$status", filter?.Status);
        AddContainsParameter(command, "$identityStatus", filter?.IdentityStatus);
        command.Parameters.AddWithValue("$role", (object?)(string.IsNullOrWhiteSpace(filter?.Role) ? null : filter.Role.Trim()) ?? DBNull.Value);
        AddContainsParameter(command, "$build", filter?.Build);
        AddContainsParameter(command, "$edition", filter?.Edition);
        command.Parameters.AddWithValue("$scanState", (object?)(string.IsNullOrWhiteSpace(filter?.ScanState) ? null : filter.ScanState.Trim()) ?? DBNull.Value);
        command.Parameters.AddWithValue("$scanAge", (object?)(string.IsNullOrWhiteSpace(filter?.ScanAge) ? null : filter.ScanAge.Trim()) ?? DBNull.Value);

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
                reader.GetString(7), discovered, reader.GetString(9), reader.GetString(10), reader.GetString(11)));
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
