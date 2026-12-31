namespace PatchBolt.Application;

/// <summary>
/// Immutable, validated description of one short-lived remote job.
/// This is a transport contract only; creating a plan does not contact an endpoint.
/// Plans can only be created through the validating factory.
/// </summary>
public sealed class RemoteJobExecutionPlan
{
    private RemoteJobExecutionPlan(
        string jobId,
        string operation,
        string taskFolderPath,
        string taskName,
        string taskRegistrationMarker,
        string runAsAccount,
        string stagingDirectoryPath,
        string directoryOwnershipMarker,
        string scriptPath,
        string resultPath,
        string progressPath,
        string stopSignalPath,
        string executable,
        string arguments)
    {
        JobId = jobId;
        Operation = operation;
        TaskFolderPath = taskFolderPath;
        TaskName = taskName;
        TaskRegistrationMarker = taskRegistrationMarker;
        RunAsAccount = runAsAccount;
        StagingDirectoryPath = stagingDirectoryPath;
        DirectoryOwnershipMarker = directoryOwnershipMarker;
        ScriptPath = scriptPath;
        ResultPath = resultPath;
        ProgressPath = progressPath;
        StopSignalPath = stopSignalPath;
        Executable = executable;
        Arguments = arguments;
    }

    public string JobId { get; }
    public string Operation { get; }
    public string TaskFolderPath { get; }
    public string TaskName { get; }
    public string TaskRegistrationMarker { get; }
    public string RunAsAccount { get; }
    public string StagingDirectoryPath { get; }
    public string DirectoryOwnershipMarker { get; }
    public string ScriptPath { get; }
    public string ResultPath { get; }
    public string ProgressPath { get; }
    public string StopSignalPath { get; }
    public string Executable { get; }
    public string Arguments { get; }

    public static RemoteJobExecutionPlan Create(string operation, string jobId)
    {
        var taskName = RemoteJobOwnershipRules.CreateTaskName(operation, jobId);
        var directoryPath = RemoteJobOwnershipRules.CreateJobDirectoryPath(jobId);
        var scriptPath = RemoteJobOwnershipRules.CreateJobScriptPath(operation, jobId);

        return new RemoteJobExecutionPlan(
            jobId,
            operation,
            @"\\PatchBolt",
            taskName,
            RemoteJobOwnershipRules.TaskRegistrationMarker,
            "SYSTEM",
            directoryPath,
            RemoteJobOwnershipRules.CreateDirectoryMarker(jobId),
            scriptPath,
            $@"{directoryPath}\\result.json",
            $@"{directoryPath}\\progress.json",
            $@"{directoryPath}\\stop.flag",
            "powershell.exe",
            $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \\"{scriptPath}\\"");
    }
}
