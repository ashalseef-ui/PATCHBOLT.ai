namespace PatchBolt.Application;

public sealed record PackageSignerEvidenceValidationResult(
    bool Accepted,
    string Code,
    string Message,
    string? SignerThumbprintSha256,
    DateTimeOffset CheckedUtc,
    string? ArtifactSha256 = null,
    long? ArtifactSizeBytes = null,
    string? EvidenceDigestSha256 = null);

public interface IPackageSignerEvidenceValidator
{
    Task<PackageSignerEvidenceValidationResult> ValidateAsync(
        string artifactId,
        string actor,
        CancellationToken cancellationToken);
}


public sealed record PackageSignerEvidenceMac(string KeyId, string HmacSha256);

public interface IPackageSignerEvidenceIntegrityProtector
{
    bool IsReady { get; }
    bool CanVerify(string keyId);
    PackageSignerEvidenceMac? Protect(string canonicalPayload);
    bool Verify(string keyId, string canonicalPayload, string hmacSha256);
}
