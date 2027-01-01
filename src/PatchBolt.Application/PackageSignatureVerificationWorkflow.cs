namespace PatchBolt.Application;

public sealed record PackageSignatureVerificationOutcome(
    string ArtifactId,
    string SignatureStatus,
    string Code,
    string Message,
    bool OperatingSystemTrustValid,
    bool ArtifactBytesUnchanged,
    bool PublisherPolicyAccepted,
    string? SignerSubject,
    string? SignerThumbprint,
    DateTimeOffset CheckedUtc);

public interface IPackageSignatureVerificationService
{
    Task<PackageSignatureVerificationOutcome?> VerifyAsync(
        string artifactId, string actor, CancellationToken cancellationToken);
}
