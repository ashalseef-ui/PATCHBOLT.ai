using Microsoft.Data.Sqlite;

namespace PatchBolt.Infrastructure;

public sealed class SqliteReadinessProbe
{
    private readonly string _connectionString;
    private readonly string _packageDirectory;

    public SqliteReadinessProbe(string databasePath, string packageDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(packageDirectory);
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath,
            Mode = SqliteOpenMode.ReadWrite,
            Cache = SqliteCacheMode.Shared,
            DefaultTimeout = 3
        }.ToString();
        _packageDirectory = Path.GetFullPath(packageDirectory);
    }

    public async Task<bool> IsReadyAsync(CancellationToken cancellationToken)
    {
        if (!Directory.Exists(_packageDirectory))
            return false;

        try
        {
            await using var connection = new SqliteConnection(_connectionString);
            await connection.OpenAsync(cancellationToken);
            await using var command = connection.CreateCommand();
            command.CommandText = "SELECT 1;";
            return Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken)) == 1;
        }
        catch (SqliteException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
    }
}
