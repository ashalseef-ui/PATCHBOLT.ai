namespace PatchBolt.Application;

/// <summary>
/// Immutable, validated description of one short-lived remote job.
/// This is a transport contract only; creating a plan does not contact an endpoint.
/// </summary>
public sealed record RemoteJobExecutionPlan(
    string JobId,
    string Operation,
    string TaskFolderPath,
    string TaskName,
    string TaskRegistrationMarker,
    string RunAsAccount,
    string StagingDirectoryPath,
    string DirectoryOwnershipMarker,
    string ScriptPath,
    string ResultPath,
    string ProgressPath,
    string StopSignalPath,
    string Executable,
    string Arguments)
{
    public static RemoteJobExecutionPlan Create(string operation, string jobId)
    {
        var taskName = RemoteJobOwnershipRules.CreateTaskName(operation, jobId);
        var directoryName = RemoteJobOwnershipRules.CreateJobDirectoryName(jobId);
        var directoryPath = RemoteJobOwnershipRules.CreateJobDirectoryPath(jobId);
        var scriptPath = RemoteJobOwnershipRules.CreateJobScriptPath(operation, jobId);

        return new RemoteJobExecutionPlan(
            JobId: jobId,
            Operation: operation,
            TaskFolderPath: @"\PatchBolt",
            TaskName: taskName,
            TaskRegistrationMarker: RemoteJobOwnershipRules.TaskRegistrationMarker,
            RunAsAccount: "SYSTEM",
            StagingDirectoryPath: directoryPath,
            DirectoryOwnershipMarker: RemoteJobOwnershipRules.CreateDirectoryMarker(jobId),
            ScriptPath: scriptPath,
            ResultPath: $@"{directoryPath}\result.json",
            ProgressPath: $@"{directoryPath}\progress.json",
            StopSignalPath: $@"{directoryPath}\stop.flag",
            Executable: "powershell.exe",
            Arguments: $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{scriptPath}\"");
    }
}
