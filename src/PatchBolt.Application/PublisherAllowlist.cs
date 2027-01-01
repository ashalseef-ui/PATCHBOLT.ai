namespace PatchBolt.Application;

public sealed record PublisherAllowlistRecord(
    string Id,
    string Thumbprint,
    IReadOnlyList<string> AllowedExtensions,
    string AddedBy,
    DateTimeOffset AddedUtc,
    string UpdatedBy,
    DateTimeOffset UpdatedUtc,
    DateTimeOffset? RevokedUtc);

public interface IPublisherAllowlistRepository
{
    Task<IReadOnlyList<PublisherAllowlistRecord>> GetAllAsync(CancellationToken cancellationToken);
    Task<PublisherAllowlistRecord> AddAsync(string thumbprint, IReadOnlyList<string> allowedExtensions,
        string actor, CancellationToken cancellationToken);
    Task<PublisherAllowlistRecord?> UpdateAsync(string id, string thumbprint,
        IReadOnlyList<string> allowedExtensions, string actor, CancellationToken cancellationToken);
    Task<PublisherAllowlistRecord?> RevokeAsync(string id, string actor, CancellationToken cancellationToken);
}

public static class PublisherAllowlistRules
{
    private static readonly HashSet<string> SupportedExtensions =
        new(StringComparer.OrdinalIgnoreCase) { ".exe", ".msi", ".msp", ".cab", ".msu" };

    public static string? NormalizeThumbprint(string? value) =>
        PackagePublisherPolicyRules.NormalizeThumbprint(value);

    public static string[]? NormalizeExtensions(IReadOnlyList<string>? extensions)
    {
        if (extensions is null || extensions.Count == 0)
            return null;
        var normalized = extensions.Select(x => x?.Trim().ToLowerInvariant() ?? string.Empty).ToArray();
        if (normalized.Any(x => !SupportedExtensions.Contains(x)) ||
            normalized.Distinct(StringComparer.OrdinalIgnoreCase).Count() != normalized.Length)
            return null;
        return normalized.OrderBy(x => x, StringComparer.Ordinal).ToArray();
    }
}
