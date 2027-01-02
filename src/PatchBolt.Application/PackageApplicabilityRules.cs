namespace PatchBolt.Application;

/// <summary>
/// Endpoint facts captured by a successful scan. These values are observations,
/// not identity proof; callers must bind them to the persisted verified scan.
/// </summary>
public sealed record EndpointApplicabilityProfile(
    string WindowsProduct,
    string Edition,
    string Architecture,
    string Build);

/// <summary>
/// Validated applicability evidence. Only trusted in-assembly evidence adapters
/// may construct this value after validating authoritative source provenance.
/// Raw catalogue rows must never be promoted without that validation.
/// </summary>
public sealed class ValidatedPackageApplicabilityEvidence
{
    internal ValidatedPackageApplicabilityEvidence(
        string packageSha256,
        string updateIdentity,
        string windowsProduct,
        string edition,
        string architecture,
        int minimumBuild,
        int maximumBuild,
        string sourceReference,
        DateTimeOffset retrievedUtc)
    {
        PackageSha256 = packageSha256;
        UpdateIdentity = updateIdentity;
        WindowsProduct = windowsProduct;
        Edition = edition;
        Architecture = architecture;
        MinimumBuild = minimumBuild;
        MaximumBuild = maximumBuild;
        SourceReference = sourceReference;
        RetrievedUtc = retrievedUtc;
    }

    public string PackageSha256 { get; }
    public string UpdateIdentity { get; }
    public string WindowsProduct { get; }
    public string Edition { get; }
    public string Architecture { get; }
    public int MinimumBuild { get; }
    public int MaximumBuild { get; }
    public string SourceReference { get; }
    public DateTimeOffset RetrievedUtc { get; }
    public string SourceId { get; init; } = "";
    public string EvidenceId { get; init; } = "";
    public DateTimeOffset ExpiresUtc { get; init; } = DateTimeOffset.MaxValue;
    public string SourceKeyId { get; init; } = "";
    public string PayloadSha256 { get; init; } = "";
}

public enum PackageApplicabilityStatus
{
    Blocked = 0,
    NotApplicable = 1,
    Applicable = 2
}

public sealed record PackageApplicabilityAssessment(
    PackageApplicabilityStatus Status,
    string Code,
    string Explanation)
{
    public bool MayProceed => Status == PackageApplicabilityStatus.Applicable;
}

/// <summary>
/// Deterministic, fail-closed applicability engine. It does not establish package
/// trust, endpoint identity, or evidence provenance; those are separate gates.
/// </summary>
public static class PackageApplicabilityRules
{
    private static readonly TimeSpan MaximumFutureClockSkew = TimeSpan.FromMinutes(5);

    public static PackageApplicabilityAssessment Evaluate(
        EndpointApplicabilityProfile? endpoint,
        string? packageSha256,
        string? updateIdentity,
        ValidatedPackageApplicabilityEvidence? evidence,
        DateTimeOffset nowUtc,
        TimeSpan maximumEvidenceAge)
    {
        if (endpoint is null)
            return Block("EndpointProfileMissing", "A successful endpoint scan profile is required.");
        if (!HasKnownText(endpoint.WindowsProduct) || !HasKnownText(endpoint.Edition) ||
            !IsSupportedArchitecture(endpoint.Architecture) || !IsBuild(endpoint.Build, out var endpointBuild))
            return Block("EndpointProfileIncomplete", "Windows product, edition, architecture and numeric build must all be known.");
        if (!PackageArtifactRules.IsValidSha256(packageSha256))
            return Block("PackageHashInvalid", "A valid package SHA-256 is required.");
        if (!HasText(updateIdentity))
            return Block("UpdateIdentityMissing", "An exact update identity is required.");
        if (evidence is null)
            return Block("ApplicabilityEvidenceMissing", "No validated authoritative applicability evidence is available.");
        if (maximumEvidenceAge <= TimeSpan.Zero)
            return Block("EvidenceAgePolicyInvalid", "The evidence freshness policy is invalid.");
        if (!PackageArtifactRules.IsValidSha256(evidence.PackageSha256) ||
            !HasText(evidence.UpdateIdentity) || !HasKnownText(evidence.WindowsProduct) ||
            !HasKnownText(evidence.Edition) || !IsSupportedArchitecture(evidence.Architecture) ||
            evidence.MinimumBuild < 0 || evidence.MaximumBuild < evidence.MinimumBuild ||
            !Uri.TryCreate(evidence.SourceReference, UriKind.Absolute, out var source) ||
            source.Scheme != Uri.UriSchemeHttps)
            return Block("ApplicabilityEvidenceInvalid", "Applicability evidence is incomplete or has invalid provenance metadata.");
        if (evidence.RetrievedUtc > nowUtc + MaximumFutureClockSkew)
            return Block("ApplicabilityEvidenceTimestampInvalid", "Applicability evidence has a future retrieval timestamp.");
        if (nowUtc - evidence.RetrievedUtc > maximumEvidenceAge || evidence.ExpiresUtc <= nowUtc)
            return Block("ApplicabilityEvidenceStale", "Applicability evidence is older than the configured freshness limit or has expired.");

        if (!string.Equals(packageSha256, evidence.PackageSha256, StringComparison.OrdinalIgnoreCase))
            return NotApplicable("PackageEvidenceMismatch", "Applicability evidence is for a different package hash.");
        if (!string.Equals(updateIdentity.Trim(), evidence.UpdateIdentity, StringComparison.OrdinalIgnoreCase))
            return NotApplicable("UpdateIdentityMismatch", "Applicability evidence identifies a different update.");
        if (!string.Equals(endpoint.WindowsProduct.Trim(), evidence.WindowsProduct, StringComparison.OrdinalIgnoreCase))
            return NotApplicable("WindowsProductMismatch", "The package does not target this Windows product.");
        if (!string.Equals(endpoint.Edition.Trim(), evidence.Edition, StringComparison.OrdinalIgnoreCase))
            return NotApplicable("WindowsEditionMismatch", "The package does not target this Windows edition.");
        if (!string.Equals(endpoint.Architecture.Trim(), evidence.Architecture, StringComparison.OrdinalIgnoreCase))
            return NotApplicable("ArchitectureMismatch", "The package architecture does not match the endpoint.");
        if (endpointBuild < evidence.MinimumBuild || endpointBuild > evidence.MaximumBuild)
            return NotApplicable("WindowsBuildOutOfRange", "The endpoint build is outside the package's supported build range.");

        return new PackageApplicabilityAssessment(
            PackageApplicabilityStatus.Applicable,
            "Applicable",
            "Validated evidence matches the exact package, update, Windows product, edition, architecture and build.");
    }

    private static bool IsBuild(string? value, out int build) =>
        int.TryParse(value, System.Globalization.NumberStyles.None,
            System.Globalization.CultureInfo.InvariantCulture, out build) && build >= 0;

    private static bool HasText(string? value) =>
        !string.IsNullOrWhiteSpace(value) && value == value.Trim() && !value.Any(char.IsControl);

    private static bool HasKnownText(string? value) =>
        HasText(value) &&
        !string.Equals(value, "Unknown", StringComparison.OrdinalIgnoreCase) &&
        !string.Equals(value, "Not available", StringComparison.OrdinalIgnoreCase);

    private static bool IsSupportedArchitecture(string? value) =>
        HasText(value) &&
        (value.Equals("x86", StringComparison.OrdinalIgnoreCase) ||
         value.Equals("x64", StringComparison.OrdinalIgnoreCase) ||
         value.Equals("arm64", StringComparison.OrdinalIgnoreCase));

    private static PackageApplicabilityAssessment Block(string code, string explanation) =>
        new(PackageApplicabilityStatus.Blocked, code, explanation);

    private static PackageApplicabilityAssessment NotApplicable(string code, string explanation) =>
        new(PackageApplicabilityStatus.NotApplicable, code, explanation);
}