using System.Net;
using Microsoft.Extensions.Http;
using System.Security.Cryptography;
using System.Text.RegularExpressions;

namespace PatchBolt.Infrastructure;

public sealed class MicrosoftLifecycleCatalogSyncService
{
    public const string SourcePageUrl = "https://learn.microsoft.com/en-us/lifecycle/products/export/";
    private const long MaxWorkbookBytes = 25 * 1024 * 1024;
    private const int MaxPageBytes = 4 * 1024 * 1024;
    private static readonly SemaphoreSlim SyncLock = new(1, 1);

    private readonly IHttpClientFactory _httpClientFactory;
    private readonly SqliteLifecycleCatalogStore _store;

    public MicrosoftLifecycleCatalogSyncService(IHttpClientFactory httpClientFactory, SqliteLifecycleCatalogStore store)
    {
        _httpClientFactory = httpClientFactory;
        _store = store;
    }

    public Task<LifecycleCatalogStatus> GetStatusAsync(CancellationToken cancellationToken) =>
        _store.GetStatusAsync(cancellationToken);

    private const string AdministratorUploadSourcePrefix = "Administrator-uploaded Microsoft lifecycle export:";
    private static readonly TimeSpan MaximumScanFallbackAge = TimeSpan.FromHours(24);

    public async Task<LifecycleCatalogStatus> RefreshForScanAsync(CancellationToken cancellationToken)
    {
        try
        {
            return await SyncAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception refreshFailure)
        {
            var status = await GetStatusAsync(cancellationToken);
            if (IsFreshAdministratorUpload(status, DateTimeOffset.UtcNow))
                return status;

            throw new InvalidOperationException(
                "Microsoft lifecycle refresh failed and no administrator-uploaded official export from the last 24 hours is active. Upload a fresh Microsoft XLSX export before retrying the scan request.",
                refreshFailure);
        }
    }

    public static bool IsFreshAdministratorUpload(LifecycleCatalogStatus status, DateTimeOffset now)
    {
        if (!status.HasActiveSnapshot ||
            status.SourceUrl is null ||
            !status.SourceUrl.StartsWith(AdministratorUploadSourcePrefix, StringComparison.Ordinal) ||
            !DateTimeOffset.TryParse(status.SnapshotRetrievedUtc,
                System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.RoundtripKind, out var retrievedUtc))
            return false;

        var age = now - retrievedUtc;
        return age >= TimeSpan.Zero && age <= MaximumScanFallbackAge;
    }

    public async Task<LifecycleCatalogStatus> SyncAsync(CancellationToken cancellationToken)
    {
        await SyncLock.WaitAsync(cancellationToken);
        string? runId = null;
        try
        {
            runId = await _store.StartRunAsync(SourcePageUrl, cancellationToken);
            var client = _httpClientFactory.CreateClient(nameof(MicrosoftLifecycleCatalogSyncService));
            client.Timeout = TimeSpan.FromSeconds(90);

            var exportUrl = await DiscoverExportUrlAsync(client, cancellationToken);
            var workbookBytes = await DownloadWorkbookAsync(client, exportUrl, cancellationToken);
            var hash = Convert.ToHexString(SHA256.HashData(workbookBytes)).ToLowerInvariant();

            using var stream = new MemoryStream(workbookBytes, writable: false);
            var workbook = MicrosoftLifecycleExportReader.Read(stream);

            await _store.ActivateSnapshotAsync(runId, exportUrl, hash, workbook, cancellationToken);
            return await _store.GetStatusAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            if (runId is not null)
                await _store.MarkFailedAsync(runId, "Cancelled", "Lifecycle sync was cancelled before activation.");
            throw;
        }
        catch (Exception ex)
        {
            if (runId is not null)
                await _store.MarkFailedAsync(runId, "Failed", ex.Message);
            throw;
        }
        finally
        {
            SyncLock.Release();
        }
    }

    public async Task<LifecycleCatalogStatus> ImportUploadAsync(
        Stream upload, string fileName, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(upload);
        ArgumentException.ThrowIfNullOrWhiteSpace(fileName);
        await SyncLock.WaitAsync(cancellationToken);
        string? runId = null;
        try
        {
            var safeName = Path.GetFileName(fileName);
            if (!string.Equals(Path.GetExtension(safeName), ".xlsx", StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Only Microsoft's XLSX lifecycle export is accepted.");

            const string uploadSource = "Administrator-uploaded Microsoft lifecycle export";
            runId = await _store.StartRunAsync(uploadSource, cancellationToken);
            await using var buffer = new MemoryStream();
            var chunk = new byte[64 * 1024];
            while (true)
            {
                var read = await upload.ReadAsync(chunk, cancellationToken);
                if (read == 0) break;
                if (buffer.Length + read > MaxWorkbookBytes)
                    throw new InvalidDataException("The uploaded lifecycle export exceeds the 25 MiB safety limit.");
                await buffer.WriteAsync(chunk.AsMemory(0, read), cancellationToken);
            }
            if (buffer.Length == 0)
                throw new InvalidDataException("The uploaded lifecycle export is empty.");

            var bytes = buffer.ToArray();
            var hash = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
            using var workbookStream = new MemoryStream(bytes, writable: false);
            var workbook = MicrosoftLifecycleExportReader.Read(workbookStream);
            await _store.ActivateSnapshotAsync(runId, uploadSource + ": " + safeName, hash, workbook, cancellationToken);
            return await _store.GetStatusAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            if (runId is not null)
                await _store.MarkFailedAsync(runId, "Cancelled", "Lifecycle export upload was cancelled before activation.");
            throw;
        }
        catch (Exception ex)
        {
            if (runId is not null)
                await _store.MarkFailedAsync(runId, "Failed", ex.Message);
            throw;
        }
        finally
        {
            SyncLock.Release();
        }
    }

    private static async Task<string> DiscoverExportUrlAsync(HttpClient client, CancellationToken cancellationToken)
    {
        using var response = await client.GetAsync(SourcePageUrl, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        response.EnsureSuccessStatusCode();
        var html = await ReadTextLimitedAsync(response, MaxPageBytes, cancellationToken);

        var match = Regex.Match(
            html,
            @"<a\b[^>]*href\s*=\s*[""'](?<href>[^""']+)[""'][^>]*>\s*(?:<[^>]+>\s*)*Export All Products",
            RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.CultureInvariant);
        if (!match.Success)
            throw new InvalidDataException("Microsoft's official lifecycle export page did not expose the documented 'Export All Products' link.");

        var href = WebUtility.HtmlDecode(match.Groups["href"].Value.Trim());
        if (!Uri.TryCreate(new Uri(SourcePageUrl), href, out var exportUri) ||
            exportUri.Scheme != Uri.UriSchemeHttps ||
            !string.Equals(exportUri.Host, "download.microsoft.com", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Microsoft's lifecycle export link did not resolve to the expected HTTPS download host.");

        return exportUri.AbsoluteUri;
    }

    private static async Task<byte[]> DownloadWorkbookAsync(
        HttpClient client, string exportUrl, CancellationToken cancellationToken)
    {
        using var response = await client.GetAsync(exportUrl, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        response.EnsureSuccessStatusCode();

        var finalUri = response.RequestMessage?.RequestUri;
        if (finalUri is null || finalUri.Scheme != Uri.UriSchemeHttps ||
            !string.Equals(finalUri.Host, "download.microsoft.com", StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("Microsoft's lifecycle export download redirected outside the approved download host.");

        if (response.Content.Headers.ContentLength is > MaxWorkbookBytes)
            throw new InvalidDataException("Microsoft's lifecycle export exceeds the 25 MiB safety limit.");

        await using var source = await response.Content.ReadAsStreamAsync(cancellationToken);
        await using var destination = new MemoryStream();
        var buffer = new byte[64 * 1024];
        while (true)
        {
            var read = await source.ReadAsync(buffer, cancellationToken);
            if (read == 0) break;
            if (destination.Length + read > MaxWorkbookBytes)
                throw new InvalidDataException("Microsoft's lifecycle export exceeds the 25 MiB safety limit.");
            await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
        }

        if (destination.Length == 0)
            throw new InvalidDataException("Microsoft's lifecycle export download was empty.");
        return destination.ToArray();
    }

    private static async Task<string> ReadTextLimitedAsync(
        HttpResponseMessage response, int maxBytes, CancellationToken cancellationToken)
    {
        if (response.Content.Headers.ContentLength is > 4 * 1024 * 1024)
            throw new InvalidDataException("Microsoft's lifecycle export page exceeds the 4 MiB safety limit.");

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        await using var memory = new MemoryStream();
        var buffer = new byte[16 * 1024];
        while (true)
        {
            var read = await stream.ReadAsync(buffer, cancellationToken);
            if (read == 0) break;
            if (memory.Length + read > maxBytes)
                throw new InvalidDataException("Microsoft's lifecycle export page exceeds the 4 MiB safety limit.");
            await memory.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
        }

        return System.Text.Encoding.UTF8.GetString(memory.ToArray());
    }
}
