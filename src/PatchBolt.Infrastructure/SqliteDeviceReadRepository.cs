using System.Text.Json;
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
            SELECT device.hostname, device.operating_system, device.ip_address, device.subnet, device.status,
                   COALESCE(scan.collected_utc, device.last_scan_utc),
                   device.object_guid, device.distinguished_name, device.last_discovered_utc,
                   device.identity_status, device.operating_system_version, device.role,
                   scan.id, scan.result_json
            FROM devices device
            LEFT JOIN endpoint_scan_results scan ON scan.id = (
                SELECT latest.id FROM endpoint_scan_results latest
                WHERE latest.hostname = device.hostname COLLATE NOCASE
                  AND latest.ad_object_guid = device.object_guid
                ORDER BY datetime(latest.collected_utc) DESC, datetime(latest.persisted_utc) DESC
                LIMIT 1
            )
            WHERE
                ($search IS NULL OR
                    device.hostname LIKE $search ESCAPE '\' OR
                    device.operating_system LIKE $search ESCAPE '\' OR
                    device.operating_system_version LIKE $search ESCAPE '\' OR
                    json_extract(scan.result_json, '$.OperatingSystem') LIKE $search ESCAPE '\' OR
                    json_extract(scan.result_json, '$.Build') LIKE $search ESCAPE '\' OR
                    device.ip_address LIKE $search ESCAPE '\' OR
                    device.subnet LIKE $search ESCAPE '\')
                AND ($operatingSystem IS NULL OR device.operating_system LIKE $operatingSystem ESCAPE '\'
                    OR device.operating_system_version LIKE $operatingSystem ESCAPE '\'
                    OR json_extract(scan.result_json, '$.OperatingSystem') LIKE $operatingSystem ESCAPE '\')
                AND ($subnet IS NULL OR device.subnet LIKE $subnet ESCAPE '\')
                AND ($status IS NULL OR device.status LIKE $status ESCAPE '\')
                AND ($identityStatus IS NULL OR device.identity_status LIKE $identityStatus ESCAPE '\')
                AND ($role IS NULL OR device.role = $role COLLATE NOCASE)
                AND ($build IS NULL OR COALESCE(json_extract(scan.result_json, '$.Build'), device.operating_system_version) LIKE $build ESCAPE '\')
                AND ($edition IS NULL OR COALESCE(json_extract(scan.result_json, '$.Edition'), device.operating_system) LIKE $edition ESCAPE '\')
                AND ($scanState IS NULL
                    OR (lower($scanState) = 'scanned' AND COALESCE(scan.collected_utc, device.last_scan_utc) IS NOT NULL)
                    OR (lower($scanState) = 'never scanned' AND COALESCE(scan.collected_utc, device.last_scan_utc) IS NULL))
                AND ($scanAge IS NULL
                    OR (lower($scanAge) = 'last 24 hours' AND datetime(COALESCE(scan.collected_utc, device.last_scan_utc)) >= datetime('now', '-24 hours'))
                    OR (lower($scanAge) = 'last 7 days' AND datetime(COALESCE(scan.collected_utc, device.last_scan_utc)) >= datetime('now', '-7 days'))
                    OR (lower($scanAge) = 'last 30 days' AND datetime(COALESCE(scan.collected_utc, device.last_scan_utc)) >= datetime('now', '-30 days'))
                    OR (lower($scanAge) = 'older than 30 days' AND COALESCE(scan.collected_utc, device.last_scan_utc) IS NOT NULL
                        AND datetime(COALESCE(scan.collected_utc, device.last_scan_utc)) < datetime('now', '-30 days')))
            ORDER BY device.hostname COLLATE NOCASE;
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
                reader.GetString(7), discovered, reader.GetString(9), reader.GetString(10), reader.GetString(11))
            {
                LastSuccessfulScanId = reader.IsDBNull(12) ? null : reader.GetString(12),
                ScanOperatingSystem = ReadScanString(reader, 13, "OperatingSystem"),
                ScanEdition = ReadScanString(reader, 13, "Edition"),
                ScanVersion = ReadScanString(reader, 13, "Version"),
                ScanBuild = ReadScanString(reader, 13, "Build"),
                ScanMode = ReadScanString(reader, 13, "ScanMode"),
                ScanPendingReboot = ReadScanBoolean(reader, 13, "PendingReboot"),
                ScanMissingUpdateCount = ReadScanUpdateCount(reader, 13)
            });
        }
        return result;
    }

    private static string ReadScanString(SqliteDataReader reader, int ordinal, string property)
    {
        if (reader.IsDBNull(ordinal)) return "";
        try
        {
            using var document = JsonDocument.Parse(reader.GetString(ordinal));
            return document.RootElement.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String
                ? value.GetString() ?? "" : "";
        }
        catch (JsonException) { return ""; }
    }

    private static bool? ReadScanBoolean(SqliteDataReader reader, int ordinal, string property)
    {
        if (reader.IsDBNull(ordinal)) return null;
        try
        {
            using var document = JsonDocument.Parse(reader.GetString(ordinal));
            return document.RootElement.TryGetProperty(property, out var value) &&
                   value.ValueKind is JsonValueKind.True or JsonValueKind.False ? value.GetBoolean() : null;
        }
        catch (JsonException) { return null; }
    }

    private static int? ReadScanUpdateCount(SqliteDataReader reader, int ordinal)
    {
        if (reader.IsDBNull(ordinal)) return null;
        try
        {
            using var document = JsonDocument.Parse(reader.GetString(ordinal));
            return document.RootElement.TryGetProperty("Updates", out var updates) && updates.ValueKind == JsonValueKind.Array
                ? updates.GetArrayLength() : null;
        }
        catch (JsonException) { return null; }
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
