using System.IO.Compression;
using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Http;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class LifecycleCatalogSyncTests
{
    [Fact]
    public async Task Failed_refresh_keeps_last_known_good_snapshot_active()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-lifecycle-{Guid.NewGuid():N}.db");
        try
        {
            var store = new SqliteLifecycleCatalogStore(path);
            var firstRun = await store.StartRunAsync(MicrosoftLifecycleCatalogSyncService.SourcePageUrl, CancellationToken.None);
            var workbook = CompleteWindowsWorkbook();
            await store.ActivateSnapshotAsync(firstRun, "https://download.microsoft.com/first.xlsx",
                new string('a', 64), workbook, CancellationToken.None);

            var failedRun = await store.StartRunAsync(MicrosoftLifecycleCatalogSyncService.SourcePageUrl, CancellationToken.None);
            await store.MarkFailedAsync(failedRun, "Failed", "The source workbook was incomplete.");

            var status = await store.GetStatusAsync(CancellationToken.None);
            Assert.True(status.HasActiveSnapshot);
            Assert.Equal("https://download.microsoft.com/first.xlsx", status.SourceUrl);
            Assert.Equal(new string('a', 64), status.Sha256);
            Assert.Equal(3, status.RecordCount);
            Assert.Equal(3, status.WindowsRecordCount);
            Assert.Equal("Failed", status.LastSyncOutcome);
            Assert.Equal("The source workbook was incomplete.", status.LastSyncMessage);
        }
        finally
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path,
                Mode = SqliteOpenMode.ReadWriteCreate,
                Cache = SqliteCacheMode.Shared,
                DefaultTimeout = 10
            }.ToString());
            SqliteConnection.ClearPool(connection);
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { if (File.Exists(path + suffix)) File.Delete(path + suffix); } catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }


    [Fact]
    public void Scan_fallback_accepts_only_recent_administrator_uploads()
    {
        var now = DateTimeOffset.UtcNow;
        var freshUpload = new LifecycleCatalogStatus(
            true, now.AddHours(-2).ToString("O"),
            "Administrator-uploaded Microsoft lifecycle export: current.xlsx",
            new string('a', 64), 100, 20, "Failed",
            now.AddMinutes(-1).ToString("O"), now.ToString("O"), "Online refresh failed.");

        Assert.True(MicrosoftLifecycleCatalogSyncService.IsFreshAdministratorUpload(freshUpload, now));
        Assert.False(MicrosoftLifecycleCatalogSyncService.IsFreshAdministratorUpload(
            freshUpload with { SnapshotRetrievedUtc = now.AddHours(-25).ToString("O") }, now));
        Assert.False(MicrosoftLifecycleCatalogSyncService.IsFreshAdministratorUpload(
            freshUpload with { SourceUrl = "https://download.microsoft.com/export.xlsx" }, now));
        Assert.False(MicrosoftLifecycleCatalogSyncService.IsFreshAdministratorUpload(
            freshUpload with { SnapshotRetrievedUtc = now.AddMinutes(1).ToString("O") }, now));
        Assert.False(MicrosoftLifecycleCatalogSyncService.IsFreshAdministratorUpload(
            freshUpload with { HasActiveSnapshot = false }, now));
    }

    [Fact]
    public async Task Scan_refresh_uses_a_fresh_administrator_upload_when_online_refresh_fails()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-lifecycle-fallback-{Guid.NewGuid():N}.db");
        try
        {
            var store = new SqliteLifecycleCatalogStore(path);
            var uploadRun = await store.StartRunAsync(
                "Administrator-uploaded Microsoft lifecycle export", CancellationToken.None);
            await store.ActivateSnapshotAsync(uploadRun,
                "Administrator-uploaded Microsoft lifecycle export: current.xlsx",
                new string('a', 64), CompleteWindowsWorkbook(), CancellationToken.None);

            var service = new MicrosoftLifecycleCatalogSyncService(new FailingLifecycleHttpClientFactory(), store);
            var status = await service.RefreshForScanAsync(CancellationToken.None);

            Assert.True(status.HasActiveSnapshot);
            Assert.StartsWith("Administrator-uploaded Microsoft lifecycle export:", status.SourceUrl);
            Assert.Equal(new string('a', 64), status.Sha256);
            Assert.Equal("Failed", status.LastSyncOutcome);
        }
        finally
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate,
                Cache = SqliteCacheMode.Shared, DefaultTimeout = 10
            }.ToString());
            SqliteConnection.ClearPool(connection);
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { if (File.Exists(path + suffix)) File.Delete(path + suffix); }
                catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task Scan_refresh_blocks_when_online_refresh_fails_and_only_an_online_snapshot_exists()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-lifecycle-no-fallback-{Guid.NewGuid():N}.db");
        try
        {
            var store = new SqliteLifecycleCatalogStore(path);
            var run = await store.StartRunAsync(
                MicrosoftLifecycleCatalogSyncService.SourcePageUrl, CancellationToken.None);
            await store.ActivateSnapshotAsync(run, "https://download.microsoft.com/current.xlsx",
                new string('b', 64), CompleteWindowsWorkbook(), CancellationToken.None);

            var service = new MicrosoftLifecycleCatalogSyncService(new FailingLifecycleHttpClientFactory(), store);

            var exception = await Assert.ThrowsAsync<InvalidOperationException>(
                () => service.RefreshForScanAsync(CancellationToken.None));

            Assert.Contains("no administrator-uploaded official export", exception.Message);
            var status = await store.GetStatusAsync(CancellationToken.None);
            Assert.True(status.HasActiveSnapshot);
            Assert.Equal("https://download.microsoft.com/current.xlsx", status.SourceUrl);
            Assert.Equal("Failed", status.LastSyncOutcome);
        }
        finally
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate,
                Cache = SqliteCacheMode.Shared, DefaultTimeout = 10
            }.ToString());
            SqliteConnection.ClearPool(connection);
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { if (File.Exists(path + suffix)) File.Delete(path + suffix); }
                catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task Active_record_reader_returns_only_the_active_snapshot()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-lifecycle-reader-{Guid.NewGuid():N}.db");
        try
        {
            var store = new SqliteLifecycleCatalogStore(path);
            var firstRun = await store.StartRunAsync(MicrosoftLifecycleCatalogSyncService.SourcePageUrl, CancellationToken.None);
            await store.ActivateSnapshotAsync(firstRun, "https://download.microsoft.com/first.xlsx",
                new string('a', 64), CompleteWindowsWorkbook(), CancellationToken.None);

            var firstRecords = await store.GetActiveRecordsAsync(CancellationToken.None);
            Assert.Equal(3, firstRecords?.Count);
            Assert.Contains(firstRecords!, row => row.ProductName == "Windows 11" && row.Release == "25H2");

            var secondRun = await store.StartRunAsync(MicrosoftLifecycleCatalogSyncService.SourcePageUrl, CancellationToken.None);
            var replacement = new MicrosoftLifecycleWorkbook(
                [Record(2, "Windows 10", new DateOnly(2025, 10, 14), "22H2"),
                 Record(3, "Windows 11", new DateOnly(2027, 10, 12), "25H2"),
                 Record(4, "Windows Server 2025", new DateOnly(2034, 11, 14), "2025"),
                 Record(5, "Windows 11", new DateOnly(2028, 10, 10), "26H2")],
                WindowsRecordCount: 4, Windows10RecordCount: 1, Windows11RecordCount: 2, WindowsServerRecordCount: 1);
            await store.ActivateSnapshotAsync(secondRun, "https://download.microsoft.com/second.xlsx",
                new string('b', 64), replacement, CancellationToken.None);

            var activeRecords = await store.GetActiveRecordsAsync(CancellationToken.None);
            Assert.Equal(4, activeRecords?.Count);
            Assert.Contains(activeRecords!, row => row.Release == "26H2");
            Assert.DoesNotContain(activeRecords!, row => row.Release == "24H2");
        }
        finally
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate,
                Cache = SqliteCacheMode.Shared, DefaultTimeout = 10
            }.ToString());
            SqliteConnection.ClearPool(connection);
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { if (File.Exists(path + suffix)) File.Delete(path + suffix); }
                catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void Coverage_validation_requires_windows_10_windows_11_and_server()
    {
        var workbook = new MicrosoftLifecycleWorkbook(
            [Record(1, "Windows 10"), Record(2, "Windows Server 2025")],
            WindowsRecordCount: 2,
            Windows10RecordCount: 1,
            Windows11RecordCount: 0,
            WindowsServerRecordCount: 1);

        Assert.Throws<InvalidDataException>(() => MicrosoftLifecycleExportReader.ValidateCoverage(workbook));
    }

    [Fact]
    public void Coverage_validation_rejects_windows_rows_without_lifecycle_dates()
    {
        var workbook = new MicrosoftLifecycleWorkbook(
            [Record(1, "Windows 10", release: "22H2", includeStartDate: false),
             Record(2, "Windows 11", release: "25H2", includeStartDate: false),
             Record(3, "Windows Server 2025", release: "2025", includeStartDate: false)],
            WindowsRecordCount: 3,
            Windows10RecordCount: 1,
            Windows11RecordCount: 1,
            WindowsServerRecordCount: 1);

        Assert.Throws<InvalidDataException>(() => MicrosoftLifecycleExportReader.ValidateCoverage(workbook));
    }

    private sealed class FailingLifecycleHttpClientFactory : IHttpClientFactory
    {
        public HttpClient CreateClient(string name) => new(new FailingLifecycleHttpMessageHandler());
    }

    private sealed class FailingLifecycleHttpMessageHandler : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromException<HttpResponseMessage>(new HttpRequestException("Simulated Microsoft export outage."));
    }

    private static MicrosoftLifecycleWorkbook CompleteWindowsWorkbook() =>
        new(
            [
                Record(2, "Windows 10", new DateOnly(2025, 10, 14), "22H2"),
                Record(3, "Windows 11", new DateOnly(2026, 10, 13), "25H2"),
                Record(4, "Windows Server 2025", new DateOnly(2034, 11, 14), "2025")
            ],
            WindowsRecordCount: 3,
            Windows10RecordCount: 1,
            Windows11RecordCount: 1,
            WindowsServerRecordCount: 1);

    [Fact]
    public void Coverage_validation_rejects_windows_11_export_ending_at_24h2()
    {
        var workbook = new MicrosoftLifecycleWorkbook(
            [
                Record(1, "Windows 10", new DateOnly(2025, 10, 14), "22H2"),
                Record(2, "Windows 11", new DateOnly(2026, 10, 13), "24H2"),
                Record(3, "Windows Server 2025", new DateOnly(2034, 11, 14), "2025")
            ],
            WindowsRecordCount: 3,
            Windows10RecordCount: 1,
            Windows11RecordCount: 1,
            WindowsServerRecordCount: 1);

        Assert.Throws<InvalidDataException>(() => MicrosoftLifecycleExportReader.ValidateCoverage(workbook));
    }


    [Fact]
    public void Xlsx_reader_rejects_archives_with_too_many_entries()
    {
        using var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            AddZipEntry(archive, "[Content_Types].xml", "<Types />");
            AddZipEntry(archive, "xl/workbook.xml", "<workbook />");
            for (var index = 0; index < 511; index++)
                AddZipEntry(archive, $"xl/extra-{index}.xml", string.Empty);
        }

        stream.Position = 0;
        Assert.Throws<InvalidDataException>(() => MicrosoftLifecycleExportReader.Read(stream));
    }

    [Fact]
    public void Xlsx_reader_rejects_entries_exceeding_expanded_size_limit()
    {
        using var stream = new MemoryStream();
        using (var archive = new ZipArchive(stream, ZipArchiveMode.Create, leaveOpen: true))
        {
            AddZipEntry(archive, "[Content_Types].xml", "<Types />");
            AddZipEntry(archive, "xl/workbook.xml", "<workbook />");
            var oversized = archive.CreateEntry("xl/oversized.xml");
            using var entryStream = oversized.Open();
            entryStream.Write(new byte[32 * 1024 * 1024 + 1]);
        }

        stream.Position = 0;
        Assert.Throws<InvalidDataException>(() => MicrosoftLifecycleExportReader.Read(stream));
    }

    private static void AddZipEntry(ZipArchive archive, string name, string content)
    {
        var entry = archive.CreateEntry(name);
        using var stream = entry.Open();
        var bytes = Encoding.UTF8.GetBytes(content);
        stream.Write(bytes);
    }

    private static MicrosoftLifecycleRecord Record(
        int row, string product, DateOnly? endDate = null, string release = "24H2", bool includeStartDate = true) =>
        new(row, product, "Enterprise", release, string.Empty, "Fixed",
            includeStartDate ? new DateOnly(2020, 1, 1) : null, endDate, null, null, null, null,
            "https://learn.microsoft.com/lifecycle");
}
