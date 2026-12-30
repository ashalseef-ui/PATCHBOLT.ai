using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

/// <summary>
/// Stores approved hardware identity baselines. This is persistence only, not an endpoint probe.
/// Callers must supply candidates obtained from the trusted read-only probe workflow.
/// </summary>
public sealed class SqliteEndpointIdentityBaselineRepository : IEndpointIdentityBaselineRepository
{
    private readonly string _connectionString;

    public SqliteEndpointIdentityBaselineRepository(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(databasePath))!);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath, Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared, DefaultTimeout = 10
        }.ToString();
        SqliteSchemaInitializer.Initialize(databasePath);
    }

    public async Task<ApprovedEndpointIdentityBaseline?> GetCurrentAsync(string hostname, CancellationToken cancellationToken)
    {
        var name = NormalizeHostname(hostname);
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, hostname, ad_object_guid, hardware_uuid, machine_guid, approved_by, approved_utc, lifecycle_state
            FROM endpoint_identity_baselines
            WHERE hostname = $hostname COLLATE NOCASE AND lifecycle_state = 'Current';
            """;
        command.Parameters.AddWithValue("$hostname", name);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        return await reader.ReadAsync(cancellationToken) ? Read(reader) : null;
    }

    public async Task<ApprovedEndpointIdentityBaseline> ApproveAsync(EndpointIdentityBaselineApproval approval, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(approval);
        var hostname = NormalizeHostname(approval.Hostname);
        if (!Guid.TryParse(approval.AdObjectGuid, out var adGuid))
            throw new ArgumentException("A valid AD object GUID is required.", nameof(approval));
        var guid = adGuid.ToString("D");
        var hardware = HardwareIdentityRules.NormalizeHardwareUuid(approval.HardwareUuid)
            ?? throw new ArgumentException("A valid, non-placeholder hardware UUID is required.", nameof(approval));
        var machine = HardwareIdentityRules.NormalizeMachineGuid(approval.MachineGuid);
        var actor = NormalizeActor(approval.ApprovedBy);
        var approvedUtc = DateTimeOffset.UtcNow;

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);

        await using (var inventory = connection.CreateCommand())
        {
            inventory.Transaction = transaction;
            inventory.CommandText = """
                SELECT hostname FROM devices
                WHERE hostname = $hostname COLLATE NOCASE
                  AND object_guid = $guid AND identity_status = 'AD identity matched';
                """;
            inventory.Parameters.AddWithValue("$hostname", hostname);
            inventory.Parameters.AddWithValue("$guid", guid);
            var inventoryHostname = await inventory.ExecuteScalarAsync(cancellationToken);
            if (inventoryHostname is null)
                throw new InvalidOperationException("Hostname and AD object GUID do not match a current imported inventory identity.");
            // Preserve the inventory's canonical hostname casing rather than the caller's input.
            hostname = Convert.ToString(inventoryHostname, System.Globalization.CultureInfo.InvariantCulture)!;
        }

        await using (var existing = connection.CreateCommand())
        {
            existing.Transaction = transaction;
            existing.CommandText = """
                SELECT hostname FROM endpoint_identity_baselines
                WHERE lifecycle_state = 'Current'
                  AND (hostname = $hostname COLLATE NOCASE OR ad_object_guid = $guid)
                LIMIT 1;
                """;
            existing.Parameters.AddWithValue("$hostname", hostname);
            existing.Parameters.AddWithValue("$guid", guid);
            var current = await existing.ExecuteScalarAsync(cancellationToken);
            if (current is not null)
                throw new InvalidOperationException("A current hardware identity baseline already exists. Retire it explicitly before re-enrollment.");
        }

        long id;
        await using (var insert = connection.CreateCommand())
        {
            insert.Transaction = transaction;
            insert.CommandText = """
                INSERT INTO endpoint_identity_baselines
                    (hostname, ad_object_guid, hardware_uuid, machine_guid, approved_by, approved_utc, lifecycle_state)
                VALUES ($hostname, $guid, $hardware, $machine, $actor, $approved, 'Current');
                SELECT last_insert_rowid();
                """;
            insert.Parameters.AddWithValue("$hostname", hostname);
            insert.Parameters.AddWithValue("$guid", guid);
            insert.Parameters.AddWithValue("$hardware", hardware);
            insert.Parameters.AddWithValue("$machine", (object?)machine ?? DBNull.Value);
            insert.Parameters.AddWithValue("$actor", actor);
            insert.Parameters.AddWithValue("$approved", approvedUtc.ToString("O"));
            id = Convert.ToInt64(await insert.ExecuteScalarAsync(cancellationToken), System.Globalization.CultureInfo.InvariantCulture);
        }

        await transaction.CommitAsync(cancellationToken);
        return new ApprovedEndpointIdentityBaseline(id, hostname, guid, hardware, machine, actor, approvedUtc, "Current");
    }

    public async Task<bool> RetireAsync(string hostname, string expectedAdObjectGuid, string actor, CancellationToken cancellationToken)
    {
        var name = NormalizeHostname(hostname);
        if (!Guid.TryParse(expectedAdObjectGuid, out var parsedGuid))
            throw new ArgumentException("A valid expected AD object GUID is required.", nameof(expectedAdObjectGuid));
        var approver = NormalizeActor(actor);
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = """
            UPDATE endpoint_identity_baselines
            SET lifecycle_state = 'Retired', retired_by = $actor, retired_utc = $retired
            WHERE hostname = $hostname COLLATE NOCASE
              AND ad_object_guid = $guid AND lifecycle_state = 'Current';
            """;
        command.Parameters.AddWithValue("$actor", approver);
        command.Parameters.AddWithValue("$retired", DateTimeOffset.UtcNow.ToString("O"));
        command.Parameters.AddWithValue("$hostname", name);
        command.Parameters.AddWithValue("$guid", parsedGuid.ToString("D"));
        var changed = await command.ExecuteNonQueryAsync(cancellationToken);
        await transaction.CommitAsync(cancellationToken);
        return changed == 1;
    }

    private static ApprovedEndpointIdentityBaseline Read(SqliteDataReader reader) =>
        new(reader.GetInt64(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
            reader.IsDBNull(4) ? null : reader.GetString(4), reader.GetString(5),
            DateTimeOffset.Parse(reader.GetString(6), System.Globalization.CultureInfo.InvariantCulture), reader.GetString(7));

    private static string NormalizeHostname(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) throw new ArgumentException("A hostname is required.", nameof(value));
        var name = value.Trim();
        if (name.Length > 63 || name.Any(char.IsWhiteSpace) ||
            name.Any(c => !(char.IsAsciiLetterOrDigit(c) || c == '-')) || name[0] == '-' || name[^1] == '-')
            throw new ArgumentException("Hostname contains unsupported characters or exceeds 63 characters.", nameof(value));
        return name;
    }

    private static string NormalizeActor(string value)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Trim().Length > 256)
            throw new ArgumentException("An authenticated approver identity is required.", nameof(value));
        return value.Trim();
    }
}
