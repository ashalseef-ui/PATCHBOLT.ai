using System.Text.RegularExpressions;

namespace PatchBolt.Application;

/// <summary>
/// Pure ownership checks for temporary remote jobs. A future transport must use these
/// rules before deleting any scheduled task or staged directory.
/// </summary>
public static partial class RemoteJobOwnershipRules
{
    public const string TaskFolderName = "PatchBolt";
    public const string TaskRegistrationMarker = "PatchBolt managed remote job v1";
    public const string DirectoryMarkerHeader = "PatchBolt managed remote job directory v1";
    public const string JobStagingRoot = @"C:\ProgramData\PatchBolt\Jobs";

    [GeneratedRegex(@"^[0-9a-f]{32}$", RegexOptions.CultureInvariant)]
    private static partial Regex JobIdPattern();

    [GeneratedRegex(@"^PatchBolt_(?:identity-probe|scan|scan-online|scan-offline|deploy|msi|remove|list|reboot|restart|verify|relay|post-restart-verify)_[0-9a-f]{32}$", RegexOptions.CultureInvariant)]
    private static partial Regex TaskNamePattern();

    [GeneratedRegex(@"^(?:identity-probe|scan|scan-online|scan-offline|deploy|msi|remove|list|reboot|restart|verify|relay|post-restart-verify)$", RegexOptions.CultureInvariant)]
    private static partial Regex OperationPattern();

    [GeneratedRegex(@"^pk-([0-9a-f]{32})$", RegexOptions.CultureInvariant)]
    private static partial Regex DirectoryNamePattern();

    public static string CreateJobId(Guid value)
    {
        if (value == Guid.Empty)
            throw new ArgumentException("A non-empty random job identifier is required.", nameof(value));
        return value.ToString("N");
    }

    public static bool IsValidJobId(string? value) =>
        value is not null && JobIdPattern().IsMatch(value);

    public static string CreateTaskName(string operation, string jobId)
    {
        if (string.IsNullOrWhiteSpace(operation) || !OperationPattern().IsMatch(operation))
            throw new ArgumentException("Unsupported remote job operation name.", nameof(operation));
        if (!IsValidJobId(jobId))
            throw new ArgumentException("Invalid remote job identifier.", nameof(jobId));
        return $"PatchBolt_{operation}_{jobId}";
    }

    public static string CreateJobDirectoryName(string jobId)
    {
        if (!IsValidJobId(jobId))
            throw new ArgumentException("Invalid remote job identifier.", nameof(jobId));
        return $"pk-{jobId}";
    }

    public static string CreateJobDirectoryPath(string jobId) =>
        $@"{JobStagingRoot}\{CreateJobDirectoryName(jobId)}";

    public static string CreateJobScriptPath(string operation, string jobId)
    {
        _ = CreateTaskName(operation, jobId); // Reuse the strict operation and job-ID allowlists.
        return $@"{CreateJobDirectoryPath(jobId)}\{operation}.ps1";
    }

    public static string CreateDirectoryMarker(string jobId)
    {
        if (!IsValidJobId(jobId))
            throw new ArgumentException("Invalid remote job identifier.", nameof(jobId));
        return $"{DirectoryMarkerHeader}\njobId={jobId}";
    }

    public static bool IsOwnedTaskIdentity(
        string? taskFolderPath, string? taskName, string? registrationMarker, string? expectedTaskName) =>
        string.Equals(taskFolderPath, @"\PatchBolt", StringComparison.OrdinalIgnoreCase) &&
        string.Equals(registrationMarker, TaskRegistrationMarker, StringComparison.Ordinal) &&
        expectedTaskName is not null && TaskNamePattern().IsMatch(expectedTaskName) &&
        string.Equals(taskName, expectedTaskName, StringComparison.Ordinal);

    public static bool IsOwnedJobDirectory(string? directoryName, string? markerContent)
    {
        if (directoryName is null || markerContent is null) return false;
        var match = DirectoryNamePattern().Match(directoryName);
        if (!match.Success) return false;
        var jobId = match.Groups[1].Value;
        return string.Equals(markerContent, CreateDirectoryMarker(jobId), StringComparison.Ordinal);
    }

    public static bool CanDeleteJobDirectory(
        string? directoryName, string? markerContent, bool ownedScheduledTaskConfirmedAbsent) =>
        ownedScheduledTaskConfirmedAbsent && IsOwnedJobDirectory(directoryName, markerContent);
}
