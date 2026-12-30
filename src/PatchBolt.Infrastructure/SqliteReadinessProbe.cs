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
            if (Convert.ToInt32(await command.ExecuteScalarAsync(cancellationToken)) != 1)
                return false;

            // Existence alone does not prove the IIS identity can persist package bytes.
            var probePath = Path.Combine(_packageDirectory, ".patchbolt-readiness-" + Guid.NewGuid().ToString("N"));
            try
            {
                await using var probe = new FileStream(probePath, FileMode.CreateNew, FileAccess.Write,
                    FileShare.None, 1, FileOptions.Asynchronous | FileOptions.DeleteOnClose);
                await probe.WriteAsync(new byte[] { 0x50 }, cancellationToken);
                await probe.FlushAsync(cancellationToken);
            }
            finally
            {
                if (File.Exists(probePath))
                    File.Delete(probePath);
            }
            return true;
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
