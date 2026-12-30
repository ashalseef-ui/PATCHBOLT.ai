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


    public static bool AllPackageVariantsNotApplicable(int appliedCount, int notApplicableCount) =>
        appliedCount == 0 && notApplicableCount > 0;

    public static string? DescribeKnownFailure(int exitCode) => exitCode switch
    {
        -2147023293 => "Fatal installer error (0x80070643); check Recovery partition space or component-store health.",
        -2146498270 => "Update failed (0x800f0922); check system-reserved space, VPN connectivity and pending restart.",
        -2146498529 => "Missing source files (0x800f081f); component store may be corrupted.",
        -2146498168 => "Component store corruption (0x800f0988); DISM RestoreHealth and SFC review may be required.",
        -2147024894 => "File not found (0x80070002); inspect Windows Update component state.",
        -2147024891 => "Access denied (0x80070005).",
        -2147024809 => "Invalid parameter (0x80070057).",
        -2147024784 or 112 => "Insufficient disk space (0x80070070).",
        1618 => "Another installation is already running; bounded retry attempts were exhausted or stopped.",
        1603 => "The installer reported a fatal error (1603).",
        _ => null
    };

    public static string FormatFailure(int exitCode)
    {
        var explanation = DescribeKnownFailure(exitCode) ?? "Installer returned an unclassified failure.";
        return $"{explanation} Exit code: {exitCode}.";
    }

    public static bool UsesCheckpointPackageHandling(
        int operatingSystemBuild, IReadOnlyList<string> packageFiles) =>
        operatingSystemBuild >= CheckpointBuildThreshold &&
        packageFiles is { Count: > 1 } &&
        packageFiles.All(file =>
            string.Equals(Path.GetExtension(file), ".msu", StringComparison.OrdinalIgnoreCase));
}
