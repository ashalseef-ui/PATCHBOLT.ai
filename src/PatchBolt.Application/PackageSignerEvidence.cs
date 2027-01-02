namespace PatchBolt.Application;

public sealed record PackageSignerEvidenceValidationResult(
    bool Accepted,
    string Code,
    string Message,
    string? SignerThumbprintSha256,
    DateTimeOffset CheckedUtc);

public interface IPackageSignerEvidenceValidator
{
    Task<PackageSignerEvidenceValidationResult> ValidateAsync(
        string artifactId,
        string actor,
        CancellationToken cancellationToken);
}
