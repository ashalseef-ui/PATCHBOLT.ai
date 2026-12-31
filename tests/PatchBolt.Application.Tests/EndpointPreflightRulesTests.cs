using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class EndpointPreflightRulesTests
{
    private static EndpointPreflightFacts SafeFacts(
        long packageBytes = 100 * 1024 * 1024,
        long? freeBytes = null) =>
        new(EndpointOperatingRole.Workstation,
            freeBytes ?? packageBytes * 3 + EndpointPreflightRules.AdditionalFreeSpaceBytes,
            packageBytes, false, false, [], [], "Windows 11 Enterprise");

    [Fact]
    public void Workstation_with_capacity_and_no_blockers_is_ready()
    {
        var result = EndpointPreflightRules.Evaluate(SafeFacts());
        Assert.Equal(EndpointPreflightDisposition.Ready, result.Disposition);
        Assert.Equal("Ready", result.Code);
        Assert.Equal(100 * 1024 * 1024 * 3L + 2L * 1024 * 1024 * 1024, result.RequiredFreeBytes);
    }

    [Theory]
    [InlineData(EndpointOperatingRole.MemberServer)]
    [InlineData(EndpointOperatingRole.DomainController)]
    [InlineData(EndpointOperatingRole.Unknown)]
    public void Server_domain_controller_and_unknown_roles_are_blocked_by_default(EndpointOperatingRole role)
    {
        var result = EndpointPreflightRules.Evaluate(SafeFacts() with { OperatingRole = role });
        Assert.Equal(EndpointPreflightDisposition.Blocked, result.Disposition);
        Assert.Equal("ProtectedEndpointRole", result.Code);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("Windows Server 2025")]
    [InlineData("Windows 11 Enterprise multi-session")]
    [InlineData("Windows 11 Enterprise Virtual Desktops")]
    public void Missing_or_server_like_os_types_are_blocked(string? operatingSystem)
    {
        var result = EndpointPreflightRules.Evaluate(
            SafeFacts() with { OperatingSystem = operatingSystem });

        Assert.Equal(EndpointPreflightDisposition.Blocked, result.Disposition);
        Assert.Equal("ProtectedEndpointOsType", result.Code);
    }

    [Fact]
    public void Pending_reboot_is_skipped_before_other_preflight_checks()
    {
        var facts = SafeFacts() with { PendingReboot = true, OnBattery = true };
        var result = EndpointPreflightRules.Evaluate(facts);
        Assert.Equal(EndpointPreflightDisposition.Skipped, result.Disposition);
        Assert.Equal("PendingReboot", result.Code);
    }

    [Fact]
    public void Battery_power_is_skipped_and_never_modified()
    {
        var result = EndpointPreflightRules.Evaluate(SafeFacts() with { OnBattery = true });
        Assert.Equal(EndpointPreflightDisposition.Skipped, result.Disposition);
        Assert.Equal("OnBattery", result.Code);
    }

    [Fact]
    public void Disabled_update_services_block_without_attempting_to_enable_them()
    {
        var result = EndpointPreflightRules.Evaluate(SafeFacts() with
        {
            DisabledRequiredServices = ["wuauserv", "BITS"]
        });
        Assert.Equal(EndpointPreflightDisposition.Blocked, result.Disposition);
        Assert.Equal("RequiredServiceDisabled", result.Code);
        Assert.Contains("BITS", result.Message);
        Assert.Contains("wuauserv", result.Message);
    }

    [Fact]
    public void Active_servicing_is_skipped_not_reported_as_install_failure()
    {
        var result = EndpointPreflightRules.Evaluate(SafeFacts() with
        {
            BusyServicingProcesses = ["TiWorker", "TrustedInstaller"]
        });
        Assert.Equal(EndpointPreflightDisposition.Skipped, result.Disposition);
        Assert.Equal("ServicingBusy", result.Code);
    }

    [Fact]
    public void Disk_space_requires_three_times_package_size_plus_two_gib()
    {
        var packageBytes = 500L * 1024 * 1024;
        var required = packageBytes * 3 + 2L * 1024 * 1024 * 1024;
        var result = EndpointPreflightRules.Evaluate(SafeFacts(packageBytes, required - 1));
        Assert.Equal(EndpointPreflightDisposition.Blocked, result.Disposition);
        Assert.Equal("InsufficientDiskSpace", result.Code);
        Assert.Equal(required, result.RequiredFreeBytes);
    }

    [Theory]
    [InlineData(0, 10)]
    [InlineData(-1, 10)]
    [InlineData(10, -1)]
    public void Invalid_package_size_or_free_space_is_blocked(long packageBytes, long freeBytes)
    {
        var result = EndpointPreflightRules.Evaluate(SafeFacts(packageBytes, freeBytes));
        Assert.Equal(EndpointPreflightDisposition.Blocked, result.Disposition);
        Assert.Equal("InvalidCapacity", result.Code);
    }

    [Fact]
    public void Overflowing_capacity_calculation_is_blocked()
    {
        var result = EndpointPreflightRules.Evaluate(SafeFacts(long.MaxValue / 2 + 1, long.MaxValue));
        Assert.Equal(EndpointPreflightDisposition.Blocked, result.Disposition);
        Assert.Equal("CapacityOverflow", result.Code);
    }
}
