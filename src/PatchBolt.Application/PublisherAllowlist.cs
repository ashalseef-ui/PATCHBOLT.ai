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
    public static string? NormalizeThumbprint(string? value) =>
        PackagePublisherPolicyRules.NormalizeThumbprint(value);

    public static string[]? NormalizeExtensions(IReadOnlyList<string>? extensions)
    {
        if (extensions is null || extensions.Count == 0)
            return null;
        var normalized = extensions.Select(PackageExtensionRules.Normalize).ToArray();
        if (normalized.Any(x => x is null))
            return null;
        var supported = normalized.Select(x => x!).ToArray();
        if (supported.Distinct(StringComparer.OrdinalIgnoreCase).Count() != supported.Length)
            return null;
        return supported.OrderBy(x => x, StringComparer.Ordinal).ToArray();
    }
}
