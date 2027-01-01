namespace PatchBolt.Application;

public sealed record PackageArtifact(
    string Id,
    string FileName,
    string Sha256,
    long SizeBytes,
    string PackageExtension,
    string StoredRelativePath,
    string ImportedBy,
    DateTimeOffset ImportedUtc,
    string SignatureStatus);

public sealed record PackageIntegrityResult(
    string ArtifactId, string ExpectedSha256, string? ActualSha256, long? ActualSizeBytes, bool IsIntact);

public interface IPackageArtifactRepository
{
    Task<PackageIntegrityResult?> VerifyIntegrityAsync(string id, CancellationToken cancellationToken);
    Task<PackageArtifact> StoreAsync(
        Stream content, string fileName, string expectedSha256, string importedBy,
        CancellationToken cancellationToken);
    Task<PackageArtifact?> GetAsync(string id, CancellationToken cancellationToken);
    Task<IReadOnlyList<PackageArtifact>> GetRecentAsync(int take, CancellationToken cancellationToken);
}

public static class PackageExtensionRules
{
    private static readonly HashSet<string> SupportedExtensions =
        new(StringComparer.OrdinalIgnoreCase) { ".msu", ".cab", ".msi", ".msp", ".exe" };

    public static string? Normalize(string? extension)
    {
        var normalized = extension?.Trim().ToLowerInvariant() ?? string.Empty;
        return SupportedExtensions.Contains(normalized) ? normalized : null;
    }

    public static bool IsSupported(string? extension) =>
        extension is not null && SupportedExtensions.Contains(extension);
}

public static class PackageArtifactRules
{
    public static bool IsSupportedFileName(string? fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName) || fileName.Length > 180 ||
            fileName != Path.GetFileName(fileName) ||
            fileName.Contains('/') || fileName.Contains('\\') ||
            fileName.Contains(':') || fileName is "." or "..")
            return false;
        return PackageExtensionRules.IsSupported(Path.GetExtension(fileName));
    }

    public static bool IsValidSha256(string? value) =>
        value is { Length: 64 } && value.All(Uri.IsHexDigit);
}
