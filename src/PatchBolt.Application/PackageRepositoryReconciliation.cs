namespace PatchBolt.Application;

public sealed record PackageRepositoryFinding(
    string Kind, string RelativePath, string? ArtifactId, string Detail, long? SizeBytes);

public sealed record PackageRepositoryReconciliationReport(
    DateTimeOffset ScannedUtc, int ArtifactCount, int ContentFileCount,
    int StagingFileCount, long? AvailableFreeBytes, long? VolumeCapacityBytes,
    bool ScanComplete, IReadOnlyList<PackageRepositoryFinding> Findings);

public interface IPackageRepositoryReconciler
{
    Task<PackageRepositoryReconciliationReport> ReconcileAsync(CancellationToken cancellationToken);
}
