using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

public sealed class SqliteSavedInventoryViewRepository : ISavedInventoryViewRepository
{
    private readonly string _connectionString;

    public SqliteSavedInventoryViewRepository(string databasePath)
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

    public async Task<IReadOnlyList<SavedInventoryView>> GetAllAsync(CancellationToken cancellationToken)
    {
        var views = new List<SavedInventoryView>();
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT id, name, owner, search, operating_system, subnet, status, identity_status, scan_state, scan_age, role, build, edition, lifecycle_status,
                   created_utc, updated_utc
            FROM saved_inventory_views
            ORDER BY name COLLATE NOCASE, created_utc DESC
            LIMIT 100;
            """;
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            views.Add(new SavedInventoryView(
                reader.GetString(0),
                reader.GetString(1),
                reader.GetString(2),
                new DeviceFilter(reader.GetString(3), reader.GetString(4), reader.GetString(5),
                    reader.GetString(6), reader.GetString(7), reader.GetString(8), reader.GetString(9), reader.GetString(10),
                    reader.GetString(11), reader.GetString(12), reader.GetString(13)),
                DateTimeOffset.Parse(reader.GetString(14), System.Globalization.CultureInfo.InvariantCulture),
                DateTimeOffset.Parse(reader.GetString(15), System.Globalization.CultureInfo.InvariantCulture)));
        }
        return views;
    }

    public async Task<SavedInventoryView> CreateAsync(
        string name, string createdBy, DeviceFilter filter, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(name) || name.Trim().Length is < 2 or > 64)
            throw new ArgumentException("Saved view name must be between 2 and 64 characters.", nameof(name));
        if (string.IsNullOrWhiteSpace(createdBy) || createdBy.Length > 256)
            throw new ArgumentException("A valid creator identity is required.", nameof(createdBy));
        ArgumentNullException.ThrowIfNull(filter);

        var id = Guid.NewGuid().ToString("N");
        var now = DateTimeOffset.UtcNow;
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO saved_inventory_views
                (id, name, owner, search, operating_system, subnet, status, identity_status, scan_state, scan_age, role, build, edition, lifecycle_status, created_utc, updated_utc)
            VALUES
                ($id, $name, $owner, $search, $os, $subnet, $status, $identity, $scanState, $scanAge, $role, $build, $edition, $lifecycleStatus, $created, $updated);
            """;
        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$name", name.Trim());
        command.Parameters.AddWithValue("$owner", createdBy);
        command.Parameters.AddWithValue("$search", filter.Search?.Trim() ?? "");
        command.Parameters.AddWithValue("$os", filter.OperatingSystem?.Trim() ?? "");
        command.Parameters.AddWithValue("$subnet", filter.Subnet?.Trim() ?? "");
        command.Parameters.AddWithValue("$status", filter.Status?.Trim() ?? "");
        command.Parameters.AddWithValue("$identity", filter.IdentityStatus?.Trim() ?? "");
        command.Parameters.AddWithValue("$scanState", filter.ScanState?.Trim() ?? "");
        command.Parameters.AddWithValue("$scanAge", filter.ScanAge?.Trim() ?? "");
        command.Parameters.AddWithValue("$role", filter.Role?.Trim() ?? "");
        command.Parameters.AddWithValue("$build", filter.Build?.Trim() ?? "");
        command.Parameters.AddWithValue("$edition", filter.Edition?.Trim() ?? "");
        command.Parameters.AddWithValue("$lifecycleStatus", filter.LifecycleStatus?.Trim() ?? "");
        command.Parameters.AddWithValue("$created", now.ToString("O"));
        command.Parameters.AddWithValue("$updated", now.ToString("O"));
        await command.ExecuteNonQueryAsync(cancellationToken);

        return new SavedInventoryView(id, name.Trim(), createdBy, filter, now, now);
    }

    public async Task<bool> DeleteAsync(string id, CancellationToken cancellationToken)
    {
        if (!Guid.TryParseExact(id, "N", out _))
            return false;
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = "DELETE FROM saved_inventory_views WHERE id = $id;";
        command.Parameters.AddWithValue("$id", id);
        return await command.ExecuteNonQueryAsync(cancellationToken) == 1;
    }
}
