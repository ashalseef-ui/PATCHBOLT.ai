namespace PatchBolt.Application;

public sealed record PackageSignatureVerificationRequest(
    string FilePath,
    string PackageExtension,
    string ExpectedSha256,
    long ExpectedSizeBytes);

public sealed record PackageSignatureVerificationResult(
    bool OperatingSystemTrustValid,
    bool ArtifactBytesUnchanged,
    string Code,
    string Message,
    string? SignerSubject,
    string? SignerThumbprintSha1,
    string? SignerThumbprintSha256,
    DateTimeOffset CheckedUtc,
    bool SignerIdentityBoundToVerifiedSignature = false,
    string? SignerIssuer = null,
    string? SignerSerialNumber = null,
    DateTimeOffset? SignerNotBeforeUtc = null,
    DateTimeOffset? SignerNotAfterUtc = null,
    string? SignatureKind = null,
    int? VerifiedSignatureIndex = null,
    string? WindowsTrustResult = null,
    string? SignerCertificateChainJson = null,
    string? SignerChainStatusJson = null,
    bool? SignerCertificateChainTrusted = null);

public interface IPackageSignatureVerifier
{
    Task<PackageSignatureVerificationResult> VerifyAsync(
        PackageSignatureVerificationRequest request,
        CancellationToken cancellationToken);
}
