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
        SqliteSchemaInitializer.Initialize(databasePath);
    }

    public async Task<InventoryImportResult> ImportAsync(
        IReadOnlyList<DiscoveredComputer> computers, CancellationToken cancellationToken)
    {
        var imported = 0;
        var updated = 0;
        var conflicts = new List<string>();

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        // Serialize competing imports before identity conflict checks.
        await using var transaction = connection.BeginTransaction(deferred: false);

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
            var discoveredUtc = DateTimeOffset.UtcNow.ToString("O");
            var existingGuid = await ScalarAsync(connection, transaction,
                "SELECT object_guid FROM devices WHERE hostname = $name COLLATE NOCASE;",
                cancellationToken, ("$name", computer.Name));
            var existingName = await ScalarAsync(connection, transaction,
                "SELECT hostname FROM devices WHERE object_guid = $guid;",
                cancellationToken, ("$guid", guid));

            if (existingName is not null &&
                !string.Equals(existingName, computer.Name, StringComparison.OrdinalIgnoreCase))
            {
                conflicts.Add($"{computer.Name}: AD object GUID is already associated with {existingName}; rename reconciliation is required.");
                continue;
            }

            if (existingGuid is not null && existingGuid.Length > 0 &&
                !string.Equals(existingGuid, guid, StringComparison.OrdinalIgnoreCase))
            {
                conflicts.Add($"{computer.Name}: hostname is already associated with a different AD object GUID. An administrator must explicitly retire the old identity before re-import.");
                continue;
            }

            // A legacy row without an AD GUID, or an explicitly retired identity, must not
            // carry forward patch or network state into the newly associated directory identity.
            var identityChanged = existingGuid is not null &&
                !string.Equals(existingGuid, guid, StringComparison.OrdinalIgnoreCase);

            if (identityChanged)
            {
                await using var retire = connection.CreateCommand();
                retire.Transaction = transaction;
                retire.CommandText = """
                    UPDATE device_identity_history
                    SET lifecycle_state = 'Retired', retired_utc = $retired
                    WHERE hostname = $name COLLATE NOCASE AND lifecycle_state = 'Current';
                    """;
                retire.Parameters.AddWithValue("$retired", discoveredUtc);
                retire.Parameters.AddWithValue("$name", computer.Name);
                await retire.ExecuteNonQueryAsync(cancellationToken);
            }

            await using (var command = connection.CreateCommand())
            {
                command.Transaction = transaction;
                command.CommandText = identityChanged
                    ? """
                      UPDATE devices SET
                          operating_system = $os,
                          operating_system_version = $osVersion,
                          ip_address = '',
                          subnet = '',
                          status = 'Discovered',
                          last_scan_utc = NULL,
                          object_guid = $guid,
                          distinguished_name = $dn,
                          last_discovered_utc = $discovered,
                          identity_status = 'AD identity matched'
                      WHERE hostname = $name COLLATE NOCASE;
                      """
                    : """
                      INSERT INTO devices
                          (hostname, operating_system, operating_system_version, status, object_guid, distinguished_name,
                           last_discovered_utc, identity_status)
                      VALUES
                          ($name, $os, $osVersion, 'Discovered', $guid, $dn, $discovered, 'AD identity matched')
                      ON CONFLICT(hostname) DO UPDATE SET
                          operating_system = excluded.operating_system,
                          operating_system_version = excluded.operating_system_version,
                          object_guid = excluded.object_guid,
                          distinguished_name = excluded.distinguished_name,
                          last_discovered_utc = excluded.last_discovered_utc,
                          identity_status = 'AD identity matched';
                      """;
                command.Parameters.AddWithValue("$name", computer.Name);
                command.Parameters.AddWithValue("$os", computer.OperatingSystem ?? "");
                command.Parameters.AddWithValue("$osVersion", computer.OperatingSystemVersion ?? "");
                command.Parameters.AddWithValue("$guid", guid);
                command.Parameters.AddWithValue("$dn", computer.DistinguishedName ?? "");
                command.Parameters.AddWithValue("$discovered", discoveredUtc);
                await command.ExecuteNonQueryAsync(cancellationToken);
            }

            await using (var history = connection.CreateCommand())
            {
                history.Transaction = transaction;
                history.CommandText = """
                    INSERT INTO device_identity_history
                        (hostname, object_guid, distinguished_name, operating_system,
                         first_seen_utc, last_seen_utc, lifecycle_state)
                    VALUES ($name, $guid, $dn, $os, $seen, $seen, 'Current')
                    ON CONFLICT DO NOTHING;
                    """;
                history.Parameters.AddWithValue("$name", computer.Name);
                history.Parameters.AddWithValue("$guid", guid);
                history.Parameters.AddWithValue("$dn", computer.DistinguishedName ?? "");
                history.Parameters.AddWithValue("$os", computer.OperatingSystem ?? "");
                history.Parameters.AddWithValue("$seen", discoveredUtc);
                await history.ExecuteNonQueryAsync(cancellationToken);

                await using var refresh = connection.CreateCommand();
                refresh.Transaction = transaction;
                refresh.CommandText = """
                    UPDATE device_identity_history
                    SET distinguished_name = $dn, operating_system = $os, last_seen_utc = $seen
                    WHERE hostname = $name COLLATE NOCASE AND object_guid = $guid
                      AND lifecycle_state = 'Current';
                    """;
                refresh.Parameters.AddWithValue("$name", computer.Name);
                refresh.Parameters.AddWithValue("$guid", guid);
                refresh.Parameters.AddWithValue("$dn", computer.DistinguishedName ?? "");
                refresh.Parameters.AddWithValue("$os", computer.OperatingSystem ?? "");
                refresh.Parameters.AddWithValue("$seen", discoveredUtc);
                await refresh.ExecuteNonQueryAsync(cancellationToken);
            }

            if (existingGuid is null) imported++; else updated++;
        }

        await transaction.CommitAsync(cancellationToken);
        return new InventoryImportResult(imported, updated, conflicts);
    }

    public async Task<bool> RetireIdentityAsync(
        string hostname, string expectedObjectGuid, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(hostname) || hostname.Length > 63 ||
            !Guid.TryParse(expectedObjectGuid, out var parsedGuid))
            throw new ArgumentException("A valid hostname and expected AD object GUID are required.");

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);
        var currentGuid = await ScalarAsync(connection, transaction,
            "SELECT object_guid FROM devices WHERE hostname = $name COLLATE NOCASE;",
            cancellationToken, ("$name", hostname.Trim()));

        if (!string.Equals(currentGuid, parsedGuid.ToString("D"), StringComparison.OrdinalIgnoreCase))
        {
            await transaction.RollbackAsync(cancellationToken);
            return false;
        }

        var retiredUtc = DateTimeOffset.UtcNow.ToString("O");
        await using (var history = connection.CreateCommand())
        {
            history.Transaction = transaction;
            history.CommandText = """
                UPDATE device_identity_history
                SET lifecycle_state = 'Retired', retired_utc = $retired
                WHERE hostname = $name COLLATE NOCASE AND object_guid = $guid
                  AND lifecycle_state = 'Current';
                """;
            history.Parameters.AddWithValue("$retired", retiredUtc);
            history.Parameters.AddWithValue("$name", hostname.Trim());
            history.Parameters.AddWithValue("$guid", parsedGuid.ToString("D"));
            await history.ExecuteNonQueryAsync(cancellationToken);
        }

        await using (var device = connection.CreateCommand())
        {
            device.Transaction = transaction;
            device.CommandText = """
                UPDATE devices SET
                    operating_system = '',
                    operating_system_version = '',
                    object_guid = '',
                    distinguished_name = '',
                    last_discovered_utc = NULL,
                    identity_status = 'Retired - awaiting re-import',
                    status = 'Unknown',
                    last_scan_utc = NULL,
                    ip_address = '',
                    subnet = ''
                WHERE hostname = $name COLLATE NOCASE;
                """;
            device.Parameters.AddWithValue("$name", hostname.Trim());
            await device.ExecuteNonQueryAsync(cancellationToken);
        }

        await transaction.CommitAsync(cancellationToken);
        return true;
    }

    private static async Task<string?> ScalarAsync(
        SqliteConnection connection, SqliteTransaction transaction,
        string sql, CancellationToken cancellationToken, params (string Name, string Value)[] parameters)
    {
        await using var command = connection.CreateCommand();
        command.Transaction = transaction;
        command.CommandText = sql;
        foreach (var (name, value) in parameters)
            command.Parameters.AddWithValue(name, value);
        var result = await command.ExecuteScalarAsync(cancellationToken);
        return result is null or DBNull ? null : Convert.ToString(result);
    }
}
