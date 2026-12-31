using Microsoft.Data.Sqlite;

namespace PatchBolt.Infrastructure;

public sealed record LifecycleCatalogStatus(
    bool HasActiveSnapshot,
    string? SnapshotRetrievedUtc,
    string? SourceUrl,
    string? Sha256,
    int? RecordCount,
    int? WindowsRecordCount,
    string? LastSyncOutcome,
    string? LastSyncStartedUtc,
    string? LastSyncCompletedUtc,
    string? LastSyncMessage);

public sealed class SqliteLifecycleCatalogStore : PatchBolt.Application.ILifecycleCatalogReader
{
    private readonly string _connectionString;

    public SqliteLifecycleCatalogStore(string databasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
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

    public async Task<string> StartRunAsync(string sourcePageUrl, CancellationToken cancellationToken)
    {
        var id = Guid.NewGuid().ToString("N");
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE lifecycle_sync_runs
            SET completed_utc = $started, outcome = 'Failed',
                message = 'Previous sync was interrupted before completion.'
            WHERE outcome = 'Running';

            INSERT INTO lifecycle_sync_runs(id, started_utc, outcome, source_url, message)
            VALUES ($id, $started, 'Running', $source, 'Download and validation in progress.');
            """;
        command.Parameters.AddWithValue("$id", id);
        command.Parameters.AddWithValue("$started", DateTimeOffset.UtcNow.ToString("O"));
        command.Parameters.AddWithValue("$source", sourcePageUrl);
        await command.ExecuteNonQueryAsync(cancellationToken);
        return id;
    }

    public async Task MarkFailedAsync(string runId, string outcome, string message)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(CancellationToken.None);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            UPDATE lifecycle_sync_runs
            SET completed_utc = $completed, outcome = $outcome, message = $message
            WHERE id = $id AND outcome = 'Running';
            """;
        command.Parameters.AddWithValue("$completed", DateTimeOffset.UtcNow.ToString("O"));
        command.Parameters.AddWithValue("$outcome", outcome);
        command.Parameters.AddWithValue("$message", Limit(message, 2000));
        command.Parameters.AddWithValue("$id", runId);
        await command.ExecuteNonQueryAsync(CancellationToken.None);
    }

    public async Task ActivateSnapshotAsync(
        string runId,
        string sourceUrl,
        string sha256,
        MicrosoftLifecycleWorkbook workbook,
        CancellationToken cancellationToken)
    {
        var snapshotId = Guid.NewGuid().ToString("N");
        var retrievedUtc = DateTimeOffset.UtcNow.ToString("O");

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = await connection.BeginTransactionAsync(cancellationToken);

        await using (var snapshot = connection.CreateCommand())
        {
            snapshot.Transaction = (SqliteTransaction)transaction;
            snapshot.CommandText = """
                INSERT INTO lifecycle_catalog_snapshots
                    (id, source_url, retrieved_utc, sha256, record_count, windows_record_count)
                VALUES ($id, $source, $retrieved, $sha, $count, $windows);
                """;
            snapshot.Parameters.AddWithValue("$id", snapshotId);
            snapshot.Parameters.AddWithValue("$source", sourceUrl);
            snapshot.Parameters.AddWithValue("$retrieved", retrievedUtc);
            snapshot.Parameters.AddWithValue("$sha", sha256);
            snapshot.Parameters.AddWithValue("$count", workbook.Records.Count);
            snapshot.Parameters.AddWithValue("$windows", workbook.WindowsRecordCount);
            await snapshot.ExecuteNonQueryAsync(cancellationToken);
        }

        await using (var insert = connection.CreateCommand())
        {
            insert.Transaction = (SqliteTransaction)transaction;
            insert.CommandText = """
                INSERT INTO lifecycle_catalog_records
                    (snapshot_id, source_row, product_name, edition, release, azure_feature,
                     support_policy, start_date, mainstream_end_date, extended_end_date,
                     retirement_date, release_start_date, release_end_date, docs_url)
                VALUES
                    ($snapshot, $row, $product, $edition, $release, $feature,
                     $policy, $start, $mainstream, $extended,
                     $retirement, $release_start, $release_end, $docs);
                """;
            var p = new Dictionary<string, SqliteParameter>
            {
                ["$snapshot"] = insert.Parameters.Add("$snapshot", SqliteType.Text),
                ["$row"] = insert.Parameters.Add("$row", SqliteType.Integer),
                ["$product"] = insert.Parameters.Add("$product", SqliteType.Text),
                ["$edition"] = insert.Parameters.Add("$edition", SqliteType.Text),
                ["$release"] = insert.Parameters.Add("$release", SqliteType.Text),
                ["$feature"] = insert.Parameters.Add("$feature", SqliteType.Text),
                ["$policy"] = insert.Parameters.Add("$policy", SqliteType.Text),
                ["$start"] = insert.Parameters.Add("$start", SqliteType.Text),
                ["$mainstream"] = insert.Parameters.Add("$mainstream", SqliteType.Text),
                ["$extended"] = insert.Parameters.Add("$extended", SqliteType.Text),
                ["$retirement"] = insert.Parameters.Add("$retirement", SqliteType.Text),
                ["$release_start"] = insert.Parameters.Add("$release_start", SqliteType.Text),
                ["$release_end"] = insert.Parameters.Add("$release_end", SqliteType.Text),
                ["$docs"] = insert.Parameters.Add("$docs", SqliteType.Text)
            };

            foreach (var record in workbook.Records)
            {
                p["$snapshot"].Value = snapshotId;
                p["$row"].Value = record.SourceRow;
                p["$product"].Value = record.ProductListingName;
                p["$edition"].Value = record.Edition;
                p["$release"].Value = record.Release;
                p["$feature"].Value = record.AzureFeature;
                p["$policy"].Value = record.SupportPolicy;
                p["$start"].Value = DateValue(record.StartDate);
                p["$mainstream"].Value = DateValue(record.MainstreamEndDate);
                p["$extended"].Value = DateValue(record.ExtendedEndDate);
                p["$retirement"].Value = DateValue(record.RetirementDate);
                p["$release_start"].Value = DateValue(record.ReleaseStartDate);
                p["$release_end"].Value = DateValue(record.ReleaseEndDate);
                p["$docs"].Value = record.DocsUrl;
                await insert.ExecuteNonQueryAsync(cancellationToken);
            }
        }

        await using (var activate = connection.CreateCommand())
        {
            activate.Transaction = (SqliteTransaction)transaction;
            activate.CommandText = """
                UPDATE lifecycle_catalog_state SET active_snapshot_id = $snapshot WHERE id = 1;
                UPDATE lifecycle_sync_runs
                SET completed_utc = $completed, outcome = 'Succeeded', source_url = $source,
                    sha256 = $sha, record_count = $count, windows_record_count = $windows,
                    snapshot_id = $snapshot, message = 'Snapshot validated and activated.'
                WHERE id = $run AND outcome = 'Running';
                """;
            activate.Parameters.AddWithValue("$snapshot", snapshotId);
            activate.Parameters.AddWithValue("$completed", retrievedUtc);
            activate.Parameters.AddWithValue("$source", sourceUrl);
            activate.Parameters.AddWithValue("$sha", sha256);
            activate.Parameters.AddWithValue("$count", workbook.Records.Count);
            activate.Parameters.AddWithValue("$windows", workbook.WindowsRecordCount);
            activate.Parameters.AddWithValue("$run", runId);
            await activate.ExecuteNonQueryAsync(cancellationToken);
        }

        await transaction.CommitAsync(cancellationToken);
    }

    public async Task<LifecycleCatalogStatus> GetStatusAsync(CancellationToken cancellationToken)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT
                s.id IS NOT NULL,
                s.retrieved_utc, s.source_url, s.sha256, s.record_count, s.windows_record_count,
                r.outcome, r.started_utc, r.completed_utc, r.message
            FROM lifecycle_catalog_state state
            LEFT JOIN lifecycle_catalog_snapshots s ON s.id = state.active_snapshot_id
            LEFT JOIN lifecycle_sync_runs r ON r.id = (
                SELECT id FROM lifecycle_sync_runs ORDER BY started_utc DESC LIMIT 1
            )
            WHERE state.id = 1;
            """;
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        if (!await reader.ReadAsync(cancellationToken))
            return new LifecycleCatalogStatus(false, null, null, null, null, null, null, null, null, null);

        return new LifecycleCatalogStatus(
            reader.GetBoolean(0),
            NullableString(reader, 1),
            NullableString(reader, 2),
            NullableString(reader, 3),
            NullableInt(reader, 4),
            NullableInt(reader, 5),
            NullableString(reader, 6),
            NullableString(reader, 7),
            NullableString(reader, 8),
            NullableString(reader, 9));
    }


    public async Task<IReadOnlyList<PatchBolt.Application.LifecycleCatalogEntry>?> GetActiveRecordsAsync(
        CancellationToken cancellationToken)
    {
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT record.product_name, record.edition, record.release, record.support_policy,
                   record.mainstream_end_date, record.extended_end_date,
                   record.retirement_date, record.release_end_date
            FROM lifecycle_catalog_state state
            JOIN lifecycle_catalog_records record ON record.snapshot_id = state.active_snapshot_id
            WHERE state.id = 1
            ORDER BY record.source_row;
            """;
        var records = new List<PatchBolt.Application.LifecycleCatalogEntry>();
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        while (await reader.ReadAsync(cancellationToken))
        {
            records.Add(new PatchBolt.Application.LifecycleCatalogEntry(
                reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
                NullableDate(reader, 4), NullableDate(reader, 5),
                NullableDate(reader, 6), NullableDate(reader, 7)));
        }
        return records.Count == 0 ? null : records;
    }

    private static DateOnly? NullableDate(SqliteDataReader reader, int ordinal) =>
        reader.IsDBNull(ordinal) ? null :
            DateOnly.ParseExact(reader.GetString(ordinal), "yyyy-MM-dd",
                System.Globalization.CultureInfo.InvariantCulture);

    private static object DateValue(DateOnly? value) => value.HasValue
        ? value.Value.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture)
        : DBNull.Value;
    private static string Limit(string value, int max) => value.Length <= max ? value : value[..max];
    private static string? NullableString(SqliteDataReader reader, int ordinal) => reader.IsDBNull(ordinal) ? null : reader.GetString(ordinal);
    private static int? NullableInt(SqliteDataReader reader, int ordinal) => reader.IsDBNull(ordinal) ? null : reader.GetInt32(ordinal);
}
