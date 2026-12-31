using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class RemoteJobOwnershipRulesTests
{
    private const string JobId = "0123456789abcdef0123456789abcdef";

    [Fact]
    public void Generated_task_name_and_marker_are_required_for_task_ownership()
    {
        var name = RemoteJobOwnershipRules.CreateTaskName("identity-probe", JobId);

        Assert.Equal("PatchBolt_identity-probe_0123456789abcdef0123456789abcdef", name);
        Assert.True(RemoteJobOwnershipRules.IsOwnedTaskIdentity(@"\PatchBolt", name, RemoteJobOwnershipRules.TaskRegistrationMarker));
        Assert.False(RemoteJobOwnershipRules.IsOwnedTaskIdentity(@"\PatchBolt", name, "other marker"));
        Assert.False(RemoteJobOwnershipRules.IsOwnedTaskIdentity(@"\PatchBolt", "PatchBolt_legacy_0123456789ab", RemoteJobOwnershipRules.TaskRegistrationMarker));
        Assert.Throws<ArgumentException>(() => RemoteJobOwnershipRules.CreateTaskName("legacy", JobId));
        Assert.False(RemoteJobOwnershipRules.IsOwnedTaskIdentity(@"\PatchBolt", "PatchBolt_scan_0123456789ABCDEF0123456789ABCDEF", RemoteJobOwnershipRules.TaskRegistrationMarker));
    }

    [Fact]
    public void Job_directory_requires_generated_name_and_exact_owner_manifest()
    {
        var name = RemoteJobOwnershipRules.CreateJobDirectoryName(JobId);
        var marker = RemoteJobOwnershipRules.CreateDirectoryMarker(JobId);

        Assert.Equal("pk-0123456789abcdef0123456789abcdefcdef0123456789abcdef", name);
        Assert.True(RemoteJobOwnershipRules.IsOwnedJobDirectory(name, marker));
        Assert.False(RemoteJobOwnershipRules.IsOwnedJobDirectory(name, marker + "\nextra"));
        Assert.False(RemoteJobOwnershipRules.IsOwnedJobDirectory("pk-legacy", marker));
        Assert.False(RemoteJobOwnershipRules.IsOwnedJobDirectory("pk-0123456789abcdef0123456789abcdefcdef0123456789abcdee", marker));
    }

    [Fact]
    public void Directory_cleanup_requires_both_ownership_proof_and_task_absence()
    {
        var name = RemoteJobOwnershipRules.CreateJobDirectoryName(JobId);
        var marker = RemoteJobOwnershipRules.CreateDirectoryMarker(JobId);

        Assert.True(RemoteJobOwnershipRules.CanDeleteJobDirectory(name, marker, true));
        Assert.False(RemoteJobOwnershipRules.CanDeleteJobDirectory(name, marker, false));
        Assert.False(RemoteJobOwnershipRules.CanDeleteJobDirectory("unrelated", marker, true));
        Assert.False(RemoteJobOwnershipRules.CanDeleteJobDirectory(name, "untrusted", true));
    }

    [Fact]
    public void Staging_paths_are_fixed_and_derived_only_from_validated_job_inputs()
    {
        Assert.Equal(
            @"C:\ProgramData\PatchBolt\Jobs\pk-0123456789abcdef0123456789abcdef",
            RemoteJobOwnershipRules.CreateJobDirectoryPath(JobId));
        Assert.Equal(
            @"C:\ProgramData\PatchBolt\Jobs\pk-0123456789abcdef0123456789abcdef\scan-online.ps1",
            RemoteJobOwnershipRules.CreateJobScriptPath("scan-online", JobId));
        Assert.Throws<ArgumentException>(() => RemoteJobOwnershipRules.CreateJobDirectoryPath("../escape"));
        Assert.Throws<ArgumentException>(() => RemoteJobOwnershipRules.CreateJobScriptPath("scan;Remove-Item", JobId));
    }

    [Fact]
    public void Invalid_job_ids_and_operation_names_are_rejected()
    {
        Assert.Throws<ArgumentException>(() => RemoteJobOwnershipRules.CreateJobDirectoryName("../escape"));
        Assert.Throws<ArgumentException>(() => RemoteJobOwnershipRules.CreateTaskName("scan;Remove-Item", JobId));
        Assert.True(RemoteJobOwnershipRules.IsValidJobId(JobId));
        Assert.False(RemoteJobOwnershipRules.IsValidJobId("0123456789ABCDEF0123456789ABCDEF"));
        Assert.Throws<ArgumentException>(() => RemoteJobOwnershipRules.CreateJobId(Guid.Empty));
        Assert.Equal("0123456789abcdef0123456789abcdef", RemoteJobOwnershipRules.CreateJobId(Guid.Parse("01234567-89ab-cdef-0123-456789abcdef")));
    }
}
