using System.Text.Json;
using System.Text.Json.Serialization;

namespace PatchBolt.Application;

/// <summary>
/// A catalogue observation is descriptive metadata only. It is never a package
/// artifact, signature verdict, publisher approval, or deployment authorization.
/// </summary>
public sealed record PackageCatalogueEntry(
    string Vendor,
    string SourceEntryId,
    string PackageName,
    string Version,
    string FileName,
    string Sha256,
    string Publisher,
    IReadOnlyList<string> OperatingSystemTargets,
    DateTimeOffset? SourcePublishedUtc,
    DateTimeOffset? SourceUpdatedUtc,
    DateTimeOffset RetrievedUtc,
    string SourceReference,
    PackageCatalogueTrustState TrustState)
{
    /// <summary>Catalogue observations must be imported and verified separately.</summary>
    public bool MayBecomePackageArtifact => false;
}

public enum PackageCatalogueTrustState
{
    Untrusted = 0
}

/// <summary>
/// Vendor-specific adapters translate a vendor feed into a common, untrusted
/// catalogue observation. Implementations must not promote package trust.
/// </summary>
public interface IPackageCatalogueAdapter
{
    string Vendor { get; }

    IReadOnlyList<PackageCatalogueEntry> Read(
        Stream source,
        string sourceReference,
        DateTimeOffset retrievedUtc,
        CancellationToken cancellationToken);
}

/// <summary>
/// Versioned JSON adapter suitable for local fixtures and vendor feed adapters.
/// A vendor-specific adapter can map another schema to this canonical contract.
/// </summary>
public sealed class JsonPackageCatalogueAdapter : IPackageCatalogueAdapter
{
    private const int MaximumFeedBytes = 4 * 1024 * 1024;
    private const int MaximumEntries = 10_000;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    public JsonPackageCatalogueAdapter(string vendor)
    {
        if (!IsSafeIdentifier(vendor, 80))
            throw new ArgumentException("A valid vendor identifier is required.", nameof(vendor));
        Vendor = vendor.Trim();
    }

    public string Vendor { get; }

    public IReadOnlyList<PackageCatalogueEntry> Read(
        Stream source,
        string sourceReference,
        DateTimeOffset retrievedUtc,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(source);
        if (!source.CanRead)
            throw new ArgumentException("The catalogue source must be readable.", nameof(source));
        if (!IsSafeSourceReference(sourceReference))
            throw new ArgumentException("A valid source reference is required.", nameof(sourceReference));
        if (retrievedUtc == default)
            throw new ArgumentException("A retrieval timestamp is required.", nameof(retrievedUtc));

        using var buffer = new MemoryStream();
        var chunk = new byte[81920];
        int read;
        while ((read = source.Read(chunk, 0, chunk.Length)) > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (buffer.Length + read > MaximumFeedBytes)
                throw new InvalidDataException("The catalogue feed exceeds the allowed size.");
            buffer.Write(chunk, 0, read);
        }

        cancellationToken.ThrowIfCancellationRequested();
        var feed = JsonSerializer.Deserialize<FeedDocument>(buffer.ToArray(), JsonOptions)
            ?? throw new InvalidDataException("The catalogue feed is empty.");
        if (feed.SchemaVersion != 1 || feed.Entries is null || feed.Entries.Count > MaximumEntries)
            throw new InvalidDataException("The catalogue schema version or entry count is invalid.");

        var ids = new HashSet<string>(StringComparer.Ordinal);
        var entries = new List<PackageCatalogueEntry>(feed.Entries.Count);
        foreach (var item in feed.Entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (item is null || !IsSafeIdentifier(item.Id, 128) || !ids.Add(item.Id) ||
                !IsSafeText(item.Name, 256) || !IsSafeText(item.Version, 80) ||
                !PackageArtifactRules.IsSupportedFileName(item.FileName) ||
                !PackageArtifactRules.IsValidSha256(item.Sha256) ||
                !IsSafeText(item.Publisher, 256) ||
                item.OperatingSystems is null || item.OperatingSystems.Count == 0 ||
                item.OperatingSystems.Count > 32 ||
                item.OperatingSystems.Any(os => !IsSafeText(os, 128)) ||
                !TryTimestamp(item.PublishedUtc, out var publishedUtc) ||
                !TryTimestamp(item.UpdatedUtc, out var updatedUtc))
                throw new InvalidDataException("The catalogue contains an invalid, duplicate or incomplete entry.");

            entries.Add(new PackageCatalogueEntry(
                Vendor,
                item.Id.Trim(),
                item.Name.Trim(),
                item.Version.Trim(),
                item.FileName,
                item.Sha256.ToLowerInvariant(),
                item.Publisher.Trim(),
                item.OperatingSystems.Select(os => os.Trim()).ToArray(),
                publishedUtc,
                updatedUtc,
                retrievedUtc,
                sourceReference,
                PackageCatalogueTrustState.Untrusted));
        }

        return entries;
    }

    private static bool TryTimestamp(string? value, out DateTimeOffset? timestamp)
    {
        timestamp = null;
        if (value is null) return true;
        if (!DateTimeOffset.TryParse(value, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.None, out var parsed))
            return false;
        timestamp = parsed;
        return true;
    }

    private static bool IsSafeIdentifier(string? value, int maximumLength) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= maximumLength &&
        value == value.Trim() && value.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.');

    private static bool IsSafeText(string? value, int maximumLength) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= maximumLength &&
        !value.Any(char.IsControl);

    private static bool IsSafeSourceReference(string? value) =>
        !string.IsNullOrWhiteSpace(value) && value.Length <= 2048 &&
        Uri.TryCreate(value, UriKind.Absolute, out var uri) &&
        (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeFile);
    
    private sealed record FeedDocument(
        [property: JsonPropertyName("schemaVersion")] int SchemaVersion,
        [property: JsonPropertyName("entries")] List<FeedEntry>? Entries);

    private sealed record FeedEntry(
        [property: JsonPropertyName("id")] string? Id,
        [property: JsonPropertyName("name")] string? Name,
        [property: JsonPropertyName("version")] string? Version,
        [property: JsonPropertyName("fileName")] string? FileName,
        [property: JsonPropertyName("sha256")] string? Sha256,
        [property: JsonPropertyName("publisher")] string? Publisher,
        [property: JsonPropertyName("operatingSystems")] List<string>? OperatingSystems,
        [property: JsonPropertyName("publishedUtc")] string? PublishedUtc,
        [property: JsonPropertyName("updatedUtc")] string? UpdatedUtc);
}
