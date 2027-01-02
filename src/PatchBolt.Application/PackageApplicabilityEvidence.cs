using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace PatchBolt.Application;

public sealed record PackageApplicabilityEvidenceRequest(
    string PackageSha256, string UpdateIdentity, EndpointApplicabilityProfile Endpoint);

/// <summary>
/// Detached signed evidence. Payload is the exact UTF-8 byte sequence signed by the source.
/// </summary>
public sealed record SignedPackageApplicabilityEvidence(
    string KeyId,
    string PayloadBase64,
    string SignatureBase64,
    string RetrievedFrom);

/// <summary>
/// Trust anchor provisioned out-of-band after the source owner and key fingerprint
/// have been independently verified. No built-in/default source is trusted.
/// </summary>
public sealed record PackageApplicabilitySourceTrust(
    string SourceId,
    string SourceUriPrefix,
    string KeyId,
    string PublicKeySubjectPublicKeyInfoBase64);

public sealed record PackageApplicabilityEvidenceDocument(
    int SchemaVersion,
    string EvidenceId,
    string SourceId,
    string SourceReference,
    string PackageSha256,
    string UpdateIdentity,
    string WindowsProduct,
    string Edition,
    string Architecture,
    int MinimumBuild,
    int MaximumBuild,
    DateTimeOffset RetrievedUtc,
    DateTimeOffset ExpiresUtc,
    string? SupersedesEvidenceId = null);

public sealed record PersistedSignedApplicabilityEvidence(
    string EvidenceId,
    string PackageSha256,
    string UpdateIdentity,
    string KeyId,
    string PayloadBase64,
    string SignatureBase64,
    string RetrievedFrom,
    string PayloadSha256,
    string RecordHmac);

public sealed record PackageApplicabilityEvidenceMac(string KeyId, string HmacSha256);

public interface IPackageApplicabilityEvidenceIntegrityProtector
{
    bool IsReady { get; }
    PackageApplicabilityEvidenceMac? Protect(string canonicalPayload);
    bool Verify(string keyId, string canonicalPayload, string hmacSha256);
}

public interface IPackageApplicabilityEvidenceProvider
{
    Task<SignedPackageApplicabilityEvidence?> GetEvidenceAsync(
        PackageApplicabilityEvidenceRequest request, CancellationToken cancellationToken);
}

public interface IPackageApplicabilityEvidenceStore
{
    Task AppendAsync(
        PackageApplicabilityEvidenceDocument document,
        SignedPackageApplicabilityEvidence signedEvidence,
        string payloadSha256,
        CancellationToken cancellationToken);

    Task<PersistedSignedApplicabilityEvidence?> GetLatestAsync(
        string packageSha256, string updateIdentity, EndpointApplicabilityProfile endpoint,
        CancellationToken cancellationToken);
}

public sealed record PackageApplicabilityEvidenceValidation(
    bool Valid,
    string Code,
    string Explanation,
    ValidatedPackageApplicabilityEvidence? Evidence,
    PackageApplicabilityEvidenceDocument? Document,
    string? PayloadSha256);

/// <summary>
/// Validates detached ECDSA-SHA256 evidence against an externally provisioned
/// source/key trust anchor. A catalogue or lifecycle row cannot create this value.
/// </summary>
public static class PackageApplicabilityEvidenceValidator
{
    private const int MaximumPayloadBytes = 256 * 1024;
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow
    };

    public static PackageApplicabilityEvidenceValidation Validate(
        SignedPackageApplicabilityEvidence? signed,
        PackageApplicabilitySourceTrust? trust,
        string expectedPackageSha256,
        string expectedUpdateIdentity,
        DateTimeOffset nowUtc,
        TimeSpan maximumEvidenceAge)
    {
        if (signed is null || trust is null)
            return Invalid("ApplicabilityEvidenceMissing", "No configured, signed authoritative evidence provider is available.");
        if (!PackageArtifactRules.IsValidSha256(expectedPackageSha256) ||
            !UpdateIdentityRules.IsValid(expectedUpdateIdentity))
            return Invalid("ApplicabilityEvidenceRequestInvalid", "The exact package SHA-256 and UpdateID/revision are required.");
        if (maximumEvidenceAge <= TimeSpan.Zero)
            return Invalid("ApplicabilityEvidencePolicyInvalid", "The evidence freshness policy is invalid.");
        if (string.IsNullOrWhiteSpace(trust.SourceId) || string.IsNullOrWhiteSpace(trust.KeyId) ||
            !string.Equals(signed.KeyId, trust.KeyId, StringComparison.Ordinal))
            return Invalid("ApplicabilityEvidenceKeyUntrusted", "The evidence signing key is not the configured source trust anchor.");
        if (!IsWithinSource(signed.RetrievedFrom, trust.SourceUriPrefix))
            return Invalid("ApplicabilityEvidenceProvenanceInvalid", "The response did not originate from the configured HTTPS source.");
        byte[] payload;
        byte[] signature;
        byte[] publicKey;
        try
        {
            payload = Convert.FromBase64String(signed.PayloadBase64);
            signature = Convert.FromBase64String(signed.SignatureBase64);
            publicKey = Convert.FromBase64String(trust.PublicKeySubjectPublicKeyInfoBase64);
        }
        catch (FormatException)
        {
            return Invalid("ApplicabilityEvidenceEncodingInvalid", "The signed evidence envelope contains invalid base64.");
        }
        if (payload.Length is 0 or > MaximumPayloadBytes || signature.Length is 0 or > 256 ||
            publicKey.Length is 0 or > 4096)
            return Invalid("ApplicabilityEvidenceSizeInvalid", "The signed evidence envelope exceeds its allowed size.");
        try
        {
            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(publicKey, out var consumed);
            if (consumed != publicKey.Length ||
                !verifier.VerifyData(payload, signature, HashAlgorithmName.SHA256))
                return Invalid("ApplicabilityEvidenceSignatureInvalid", "The source signature is invalid.");
        }
        catch (CryptographicException)
        {
            return Invalid("ApplicabilityEvidenceKeyInvalid", "The configured evidence public key is invalid.");
        }

        PackageApplicabilityEvidenceDocument? document;
        try
        {
            using var json = JsonDocument.Parse(payload, new JsonDocumentOptions { MaxDepth = 16 });
            if (json.RootElement.ValueKind != JsonValueKind.Object || HasDuplicateProperties(json.RootElement))
                return Invalid("ApplicabilityEvidenceSchemaInvalid", "Evidence JSON is ambiguous or not an object.");
            document = JsonSerializer.Deserialize<PackageApplicabilityEvidenceDocument>(payload, JsonOptions);
        }
        catch (Exception ex) when (ex is JsonException or NotSupportedException)
        {
            return Invalid("ApplicabilityEvidenceSchemaInvalid", "Evidence JSON is malformed or uses an unsupported schema.");
        }
        if (document is null || document.SchemaVersion != 1 ||
            !Guid.TryParseExact(document.EvidenceId, "N", out _) ||
            (document.SupersedesEvidenceId is not null &&
             (!Guid.TryParseExact(document.SupersedesEvidenceId, "N", out _) ||
              string.Equals(document.EvidenceId, document.SupersedesEvidenceId, StringComparison.Ordinal))) ||
            !string.Equals(document.SourceId, trust.SourceId, StringComparison.Ordinal) ||
            !IsWithinSource(document.SourceReference, trust.SourceUriPrefix) ||
            !PackageArtifactRules.IsValidSha256(document.PackageSha256) ||
            !UpdateIdentityRules.IsValid(document.UpdateIdentity) ||
            !IsKnownWindowsProduct(document.WindowsProduct) ||
            !IsSafeField(document.Edition, 80) ||
            !IsSupportedArchitecture(document.Architecture) ||
            document.MinimumBuild < 1 || document.MaximumBuild < document.MinimumBuild)
            return Invalid("ApplicabilityEvidenceSchemaInvalid", "Evidence fields, source identity, product profile or build range are invalid.");

        if (!string.Equals(document.PackageSha256, expectedPackageSha256, StringComparison.OrdinalIgnoreCase))
            return Invalid("PackageEvidenceMismatch", "The evidence is bound to a different package SHA-256.");
        if (!string.Equals(document.UpdateIdentity, UpdateIdentityRules.Normalize(expectedUpdateIdentity), StringComparison.Ordinal))
            return Invalid("UpdateIdentityMismatch", "The evidence is bound to a different UpdateID/revision.");
        if (document.RetrievedUtc > nowUtc.AddMinutes(2) || document.ExpiresUtc <= document.RetrievedUtc ||
            document.ExpiresUtc > document.RetrievedUtc.Add(maximumEvidenceAge))
            return Invalid("ApplicabilityEvidenceTimestampInvalid", "Evidence timestamps are future-dated or have an invalid validity window.");
        if (nowUtc - document.RetrievedUtc > maximumEvidenceAge || document.ExpiresUtc <= nowUtc)
            return Invalid("ApplicabilityEvidenceStale", "The signed applicability evidence is stale or expired.");

        var digest = Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant();
        var validated = new ValidatedPackageApplicabilityEvidence(
            document.PackageSha256, UpdateIdentityRules.Normalize(document.UpdateIdentity),
            document.WindowsProduct, document.Edition, document.Architecture,
            document.MinimumBuild, document.MaximumBuild, document.SourceReference,
            document.RetrievedUtc)
        {
            SourceId = document.SourceId,
            EvidenceId = document.EvidenceId,
            ExpiresUtc = document.ExpiresUtc,
            SourceKeyId = signed.KeyId,
            PayloadSha256 = digest
        };
        return new PackageApplicabilityEvidenceValidation(true, "Validated", "Signed source provenance and exact applicability bindings validated.", validated, document, digest);
    }

    private static bool IsWithinSource(string? candidate, string configuredPrefix)
    {
        if (!Uri.TryCreate(configuredPrefix, UriKind.Absolute, out var prefix) ||
            prefix.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(prefix.UserInfo) ||
            !string.IsNullOrEmpty(prefix.Query) || !string.IsNullOrEmpty(prefix.Fragment) ||
            !Uri.TryCreate(candidate, UriKind.Absolute, out var actual) ||
            actual.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(actual.UserInfo) ||
            !string.IsNullOrEmpty(actual.Fragment) ||
            !string.Equals(actual.Host, prefix.Host, StringComparison.OrdinalIgnoreCase) ||
            actual.Port != prefix.Port)
            return false;
        var normalizedPrefix = prefix.AbsolutePath.TrimEnd('/');
        return normalizedPrefix.Length == 0 ||
            string.Equals(actual.AbsolutePath, normalizedPrefix, StringComparison.Ordinal) ||
            actual.AbsolutePath.StartsWith(normalizedPrefix + "/", StringComparison.Ordinal);
    }

    private static bool IsPathWithinPrefix(string candidatePath, string prefixPath)
    {
        var normalizedPrefix = prefixPath.TrimEnd('/');
        return normalizedPrefix.Length == 0 ||
            string.Equals(candidatePath, normalizedPrefix, StringComparison.Ordinal) ||
            candidatePath.StartsWith(normalizedPrefix + "/", StringComparison.Ordinal);
    }

    private static bool IsKnownWindowsProduct(string value) =>
        value is "Windows 10" or "Windows 11";

    private static bool IsSupportedArchitecture(string value) =>
        value is "x86" or "x64" or "arm64";

    private static bool IsSafeField(string? value, int max) =>
        !string.IsNullOrWhiteSpace(value) && value == value.Trim() &&
        value.Length <= max && !value.Any(char.IsControl) &&
        !string.Equals(value, "Unknown", StringComparison.OrdinalIgnoreCase);

    private static bool HasDuplicateProperties(JsonElement element)
    {
        var names = new HashSet<string>(StringComparer.Ordinal);
        foreach (var property in element.EnumerateObject())
            if (!names.Add(property.Name)) return true;
        return false;
    }

    private static PackageApplicabilityEvidenceValidation Invalid(string code, string message) =>
        new(false, code, message, null, null, null);
}

public static class UpdateIdentityRules
{
    public static bool IsValid(string? value)
    {
        if (string.IsNullOrWhiteSpace(value) || value != value.Trim()) return false;
        var parts = value.Split(':');
        return parts.Length == 2 &&
            Guid.TryParseExact(parts[0], "D", out var id) &&
            string.Equals(parts[0], id.ToString("D"), StringComparison.OrdinalIgnoreCase) &&
            int.TryParse(parts[1], System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out var revision) && revision > 0 &&
            string.Equals(parts[1], revision.ToString(System.Globalization.CultureInfo.InvariantCulture), StringComparison.Ordinal);
    }

    public static string Normalize(string value)
    {
        if (!IsValid(value)) throw new ArgumentException("Update identity must be a canonical UpdateID GUID and positive revision, formatted GUID:revision.", nameof(value));
        var parts = value.Split(':');
        return Guid.Parse(parts[0]).ToString("D") + ":" + parts[1];
    }
}

public sealed record PackageApplicabilityEvaluation(
    PackageApplicabilityAssessment Assessment,
    string? EvidenceId,
    string? PayloadSha256);

public interface IPackageApplicabilityAssessmentService
{
    Task<PackageApplicabilityEvaluation> EvaluateAndPersistAsync(
        string packageSha256, string updateIdentity, EndpointApplicabilityProfile endpoint,
        DateTimeOffset nowUtc, CancellationToken cancellationToken);

    Task<PackageApplicabilityEvaluation> RevalidateAsync(
        string packageSha256, string updateIdentity, EndpointApplicabilityProfile endpoint,
        DateTimeOffset nowUtc, CancellationToken cancellationToken);
}
