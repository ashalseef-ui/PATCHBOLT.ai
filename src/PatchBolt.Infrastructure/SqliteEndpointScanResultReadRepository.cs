using System.Text.Json;
using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

public sealed class SqliteEndpointScanResultReadRepository : IEndpointScanResultReadRepository
{
    private readonly string _connectionString;

    public SqliteEndpointScanResultReadRepository(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            ForeignKeys = true,
            DefaultTimeout = 10
        }.ToString();
        SqliteSchemaInitializer.Initialize(databasePath);
    }

    public async Task<EndpointScanReport?> GetLatestAsync(string hostname, CancellationToken cancellationToken)
    {
        if (!ActiveDirectoryComputerRules.IsValidComputerName(hostname))
            throw new ArgumentException("A valid endpoint hostname is required.", nameof(hostname));

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT result.id, result.job_id, result.hostname, result.ad_object_guid,
                   result.scan_mode, result.collected_utc, result.persisted_utc,
                   result.lifecycle_status, result.lifecycle_support_end_date,
                   result.lifecycle_message, result.lifecycle_snapshot_id,
                   snapshot.sha256, snapshot.retrieved_utc, snapshot.source_url,
                   result.result_json
            FROM endpoint_scan_results result
            JOIN devices device
              ON device.hostname = result.hostname COLLATE NOCASE
             AND device.object_guid = result.ad_object_guid
            JOIN lifecycle_catalog_snapshots snapshot
              ON snapshot.id = result.lifecycle_snapshot_id
            WHERE result.hostname = $hostname COLLATE NOCASE
            ORDER BY datetime(result.collected_utc) DESC, datetime(result.persisted_utc) DESC
            LIMIT 1;
            """;
        command.Parameters.AddWithValue("$hostname", hostname);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken)) return null;

        var result = JsonSerializer.Deserialize<EndpointScanResult>(reader.GetString(14))
            ?? throw new InvalidOperationException("The persisted endpoint scan result could not be deserialized.");
        // Older persisted schema-v1 scans predate architecture collection and remain display-only.
        if (string.IsNullOrWhiteSpace(result.Architecture))
            result = result with { Architecture = "Unknown" };
        return new EndpointScanReport(
            reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
            reader.GetString(4),
            DateTimeOffset.Parse(reader.GetString(5), System.Globalization.CultureInfo.InvariantCulture),
            DateTimeOffset.Parse(reader.GetString(6), System.Globalization.CultureInfo.InvariantCulture),
            reader.GetString(7),
            reader.IsDBNull(8) ? null : DateOnly.ParseExact(reader.GetString(8), "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture),
            reader.GetString(9), reader.GetString(10), reader.GetString(11),
            DateTimeOffset.Parse(reader.GetString(12), System.Globalization.CultureInfo.InvariantCulture),
            reader.GetString(13), result);
    }
}
