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
