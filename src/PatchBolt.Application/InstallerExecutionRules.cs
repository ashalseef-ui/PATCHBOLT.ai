namespace PatchBolt.Application;

public static class InstallerExecutionRules
{
    public const int InstallerBusyExitCode = 1618;
    public const int SuccessExitCode = 0;
    public const int SuccessRebootRequiredExitCode = 3010;
    public const int SuccessRestartInitiatedExitCode = 1641;
    public const int AlreadyInstalledExitCode = 2359302;
    public const int NotApplicableExitCode = -2145124329;
    public const int AlternatePackageNotApplicableExitCode = -2146498530;
    public const int MaximumInstallerBusyRetries = 2;
    public const int InstallerBusyRetryDelaySeconds = 60;
    public const int CheckpointBuildThreshold = 26100;

    public static bool CanRetryInstallerBusy(
        int exitCode, int retriesAlreadyPerformed, bool stopRequested) =>
        exitCode == InstallerBusyExitCode &&
        retriesAlreadyPerformed >= 0 &&
        retriesAlreadyPerformed < MaximumInstallerBusyRetries &&
        !stopRequested;

    public static bool IsNotApplicable(int exitCode) =>
        exitCode is NotApplicableExitCode or AlternatePackageNotApplicableExitCode;

    public static bool IsSuccessful(int exitCode) =>
        exitCode is SuccessExitCode or AlreadyInstalledExitCode or
            SuccessRebootRequiredExitCode or SuccessRestartInitiatedExitCode;

    public static bool RequiresRestart(int exitCode) =>
        exitCode is SuccessRebootRequiredExitCode or SuccessRestartInitiatedExitCode;

    public static bool BlocksFollowingUpdates(bool requiredUpdate, int exitCode) =>
        requiredUpdate && !IsSuccessful(exitCode) && !IsNotApplicable(exitCode);

    public static bool UsesCheckpointPackageHandling(
        int operatingSystemBuild, IReadOnlyList<string> packageFiles) =>
        operatingSystemBuild >= CheckpointBuildThreshold &&
        packageFiles is { Count: > 1 } &&
        packageFiles.All(file =>
            string.Equals(Path.GetExtension(file), ".msu", StringComparison.OrdinalIgnoreCase));
}
