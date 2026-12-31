using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class RemoteJobExecutionPlanTests
{
    private const string JobId = "0123456789abcdef0123456789abcdef";

    [Fact]
    public void Creates_a_consistent_isolated_system_task_plan()
    {
        var plan = RemoteJobExecutionPlan.Create("scan-online", JobId);

        Assert.Equal(JobId, plan.JobId);
        Assert.Equal("scan-online", plan.Operation);
        Assert.Equal(@"\PatchBolt", plan.TaskFolderPath);
        Assert.Equal("PatchBolt_scan-online_0123456789abcdef0123456789abcdef", plan.TaskName);
        Assert.Equal(RemoteJobOwnershipRules.TaskRegistrationMarker, plan.TaskRegistrationMarker);
        Assert.Equal("SYSTEM", plan.RunAsAccount);
        Assert.Equal(@"C:\ProgramData\PatchBolt\Jobs\pk-0123456789abcdef0123456789abcdefcdef0123456789abcdef", plan.StagingDirectoryPath);
        Assert.Equal(RemoteJobOwnershipRules.CreateDirectoryMarker(JobId), plan.DirectoryOwnershipMarker);
        Assert.Equal(@"C:\ProgramData\PatchBolt\Jobs\pk-0123456789abcdef0123456789abcdef\scan-online.ps1", plan.ScriptPath);
        Assert.Equal(@"C:\ProgramData\PatchBolt\Jobs\pk-0123456789abcdef0123456789abcdef\result.json", plan.ResultPath);
        Assert.Equal(@"C:\ProgramData\PatchBolt\Jobs\pk-0123456789abcdef0123456789abcdef\progress.json", plan.ProgressPath);
        Assert.Equal(@"C:\ProgramData\PatchBolt\Jobs\pk-0123456789abcdef0123456789abcdef\stop.flag", plan.StopSignalPath);
        Assert.Equal("powershell.exe", plan.Executable);
        Assert.Equal(
            "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"C:\\ProgramData\\PatchBolt\\Jobs\\pk-0123456789abcdef0123456789abcdef\\scan-online.ps1\"",
            plan.Arguments);
    }

    [Theory]
    [InlineData("../escape", "0123456789ab")]
    [InlineData("scan;Remove-Item", "0123456789ab")]
    [InlineData("scan-online", "../escape")]
    [InlineData("scan-online", "0123456789AB")]
    public void Rejects_invalid_operation_or_job_id(string operation, string jobId)
    {
        Assert.Throws<ArgumentException>(() => RemoteJobExecutionPlan.Create(operation, jobId));
    }
}
