namespace PatchBolt.Application;

public sealed record PublisherAllowlistEntry(
    string Thumbprint, IReadOnlyList<string> AllowedExtensions);

public sealed record PublisherPolicyResult(bool Accepted, string Code, string Message);

public static class PackagePublisherPolicyRules
{
    private static readonly HashSet<string> SupportedExtensions =
        new(StringComparer.OrdinalIgnoreCase) { ".msu", ".cab", ".msi", ".msp", ".exe" };

    public static PublisherPolicyResult Evaluate(
        bool operatingSystemTrustValid,
        string? signerThumbprint,
        string? packageExtension,
        IReadOnlyList<PublisherAllowlistEntry> allowlist)
    {
        if (!operatingSystemTrustValid)
            return Reject("SignatureNotTrusted", "Windows Authenticode trust validation did not succeed.");
        var normalizedThumbprint = NormalizeThumbprint(signerThumbprint);
        if (normalizedThumbprint is null)
            return Reject("SignerThumbprintInvalid", "Signer certificate thumbprint is missing or malformed.");
        if (string.IsNullOrWhiteSpace(packageExtension) ||
            !SupportedExtensions.Contains(packageExtension.Trim()))
            return Reject("PackageExtensionUnsupported", "Package extension is not in the supported installer set.");
        if (allowlist is null || allowlist.Count == 0)
            return Reject("PublisherAllowlistEmpty", "No trusted publisher certificates are configured; package trust is denied.");

        foreach (var entry in allowlist)
        {
            if (entry is null || NormalizeThumbprint(entry.Thumbprint) is null ||
                entry.AllowedExtensions is null || entry.AllowedExtensions.Count == 0 ||
                entry.AllowedExtensions.Any(extension =>
                    string.IsNullOrWhiteSpace(extension) ||
                    !SupportedExtensions.Contains(extension.Trim())))
                return Reject("PublisherPolicyInvalid", "Publisher allowlist contains an invalid entry; package trust is denied.");
        }

        var allowed = allowlist.Any(entry =>
            string.Equals(NormalizeThumbprint(entry.Thumbprint), normalizedThumbprint, StringComparison.Ordinal) &&
            entry.AllowedExtensions.Any(extension =>
                string.Equals(extension.Trim(), packageExtension.Trim(), StringComparison.OrdinalIgnoreCase)));
        return allowed
            ? new PublisherPolicyResult(true, "PublisherAllowed", "Signer certificate thumbprint is explicitly allowlisted for this package type.")
            : Reject("PublisherNotAllowed", "Signer certificate thumbprint or package type is not explicitly allowlisted.");
    }

    public static string? NormalizeThumbprint(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return null;
        var normalized = new string(value.Where(character => !char.IsWhiteSpace(character)).ToArray())
            .ToUpperInvariant();
        return normalized.Length is 40 or 64 && normalized.All(Uri.IsHexDigit)
            ? normalized : null;
    }

    private static PublisherPolicyResult Reject(string code, string message) =>
        new(false, code, message);
}
