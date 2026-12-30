using PatchBolt.Application;
using PatchBolt.Core;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class EndpointIdentityEnrollmentServiceTests
{
    private const string Host = "PC-01";
    private const string AdGuid = "11111111-2222-3333-4444-555555555555";
    private const string Hardware = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    private const string Machine = "99999999-8888-7777-6666-555555555555";

    [Fact]
    public async Task Enrollment_requeries_AD_after_probe_and_saves_only_trusted_hardware_identity()
    {
        var directory = new SequenceDirectory(
            new CurrentDirectoryEndpointIdentity(Host, AdGuid, "example.test", "CN=PC-01,DC=example,DC=test"),
            new CurrentDirectoryEndpointIdentity(Host, AdGuid, "example.test", "CN=PC-01,DC=example,DC=test"));
        var baselines = new CapturingBaselineRepository();
        var probe = new CapturingProbe(new(Host, "example.test", Hardware, Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityEnrollmentService(directory, Inventory(AdGuid), baselines, probe);

        var result = await service.EnrollAsync(Host, "", "EXAMPLE\\admin", CancellationToken.None);

        Assert.Equal(2, directory.Calls);
        Assert.True(probe.Called);
        Assert.Equal(AdGuid, baselines.Approval!.AdObjectGuid);
        Assert.Equal(Hardware, baselines.Approval.HardwareUuid);
        Assert.Equal(Machine, baselines.Approval.MachineGuid);
        Assert.Equal("EXAMPLE\\admin", baselines.Approval.ApprovedBy);
        Assert.Equal(Hardware, result.Baseline.HardwareUuid);
    }

    [Fact]
    public async Task Enrollment_refuses_when_AD_identity_changes_during_probe()
    {
        var directory = new SequenceDirectory(
            new CurrentDirectoryEndpointIdentity(Host, AdGuid, "example.test", "CN=PC-01,DC=example,DC=test"),
            new CurrentDirectoryEndpointIdentity(Host, Guid.NewGuid().ToString("D"), "example.test", "CN=PC-01,DC=example,DC=test"));
        var baselines = new CapturingBaselineRepository();
        var probe = new CapturingProbe(new(Host, "example.test", Hardware, Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityEnrollmentService(directory, Inventory(AdGuid), baselines, probe);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.EnrollAsync(Host, "", "EXAMPLE\\admin", CancellationToken.None));

        Assert.True(probe.Called);
        Assert.Null(baselines.Approval);
    }

    [Fact]
    public async Task Enrollment_refuses_to_probe_when_inventory_AD_identity_is_not_current()
    {
        var directory = new SequenceDirectory(new CurrentDirectoryEndpointIdentity(Host, AdGuid, "example.test", "CN=PC-01,DC=example,DC=test"));
        var baselines = new CapturingBaselineRepository();
        var probe = new CapturingProbe(new(Host, "example.test", Hardware, Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityEnrollmentService(directory, Inventory(Guid.NewGuid().ToString("D")), baselines, probe);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.EnrollAsync(Host, "", "EXAMPLE\\\\admin", CancellationToken.None));

        Assert.False(probe.Called);
        Assert.Null(baselines.Approval);
    }

    [Fact]
    public async Task Enrollment_refuses_placeholder_hardware_uuid_even_when_machine_guid_exists()
    {
        var directory = new SequenceDirectory(
            new CurrentDirectoryEndpointIdentity(Host, AdGuid, "example.test", "CN=PC-01,DC=example,DC=test"));
        var baselines = new CapturingBaselineRepository();
        var probe = new CapturingProbe(new(Host, "example.test",
            "03000200-0400-0500-0006-000700080009", Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityEnrollmentService(directory, Inventory(AdGuid), baselines, probe);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.EnrollAsync(Host, "", "EXAMPLE\\admin", CancellationToken.None));

        Assert.Null(baselines.Approval);
        Assert.Equal(1, directory.Calls);
    }

    [Fact]
    public async Task Enrollment_refuses_wrong_endpoint_domain_and_does_not_requery_or_save()
    {
        var directory = new SequenceDirectory(
            new CurrentDirectoryEndpointIdentity(Host, AdGuid, "example.test", "CN=PC-01,DC=example,DC=test"));
        var baselines = new CapturingBaselineRepository();
        var probe = new CapturingProbe(new(Host, "other.test", Hardware, Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityEnrollmentService(directory, Inventory(AdGuid), baselines, probe);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.EnrollAsync(Host, "", "EXAMPLE\\admin", CancellationToken.None));

        Assert.Equal(1, directory.Calls);
        Assert.Null(baselines.Approval);
    }

    [Fact]
    public async Task Enrollment_requires_existing_baseline_to_be_retired_before_replacement()
    {
        var existing = new ApprovedEndpointIdentityBaseline(5, Host, AdGuid, Hardware, Machine,
            "EXAMPLE\\admin", DateTimeOffset.UtcNow, "Current");
        var directory = new SequenceDirectory(new CurrentDirectoryEndpointIdentity(Host, AdGuid, "example.test", "CN=PC-01,DC=example,DC=test"));
        var baselines = new CapturingBaselineRepository(existing);
        var probe = new CapturingProbe(new(Host, "example.test", Hardware, Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityEnrollmentService(directory, Inventory(AdGuid), baselines, probe);

        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            service.EnrollAsync(Host, "", "EXAMPLE\\admin", CancellationToken.None));

        Assert.Equal(0, directory.Calls);
        Assert.False(probe.Called);
    }

    private static FakeInventory Inventory(string guid) => new(new Device(
        Host, "Windows 11", "", "", "Unknown", null, guid, "", null, "AD identity matched"));

    private sealed class FakeInventory : IDeviceReadRepository
    {
        private readonly IReadOnlyList<Device> _devices;
        public FakeInventory(params Device[] devices) => _devices = devices;
        public Task<IReadOnlyList<Device>> GetDevicesAsync(DeviceFilter? filter, CancellationToken cancellationToken) =>
            Task.FromResult(_devices);
    }

    private sealed class SequenceDirectory(params CurrentDirectoryEndpointIdentity?[] identities) : IActiveDirectoryIdentityReader
    {
        private int _calls;
        public int Calls => _calls;
        public Task<CurrentDirectoryEndpointIdentity?> ReadCurrentAsync(string hostname, string searchBase, CancellationToken cancellationToken)
        {
            var index = Interlocked.Increment(ref _calls) - 1;
            return Task.FromResult(index < identities.Length ? identities[index] : identities.LastOrDefault());
        }
    }

    private sealed class CapturingBaselineRepository(ApprovedEndpointIdentityBaseline? current = null) : IEndpointIdentityBaselineRepository
    {
        public EndpointIdentityBaselineApproval? Approval { get; private set; }
        public Task<ApprovedEndpointIdentityBaseline?> GetCurrentAsync(string hostname, CancellationToken cancellationToken) =>
            Task.FromResult(current);
        public Task<ApprovedEndpointIdentityBaseline> ApproveAsync(EndpointIdentityBaselineApproval approval, CancellationToken cancellationToken)
        {
            Approval = approval;
            return Task.FromResult(new ApprovedEndpointIdentityBaseline(7, approval.Hostname, approval.AdObjectGuid,
                approval.HardwareUuid, approval.MachineGuid, approval.ApprovedBy, DateTimeOffset.UtcNow, "Current"));
        }
        public Task<bool> RetireAsync(string hostname, string expectedAdObjectGuid, string actor, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }

    private sealed class CapturingProbe(EndpointIdentityProbeResult result) : IEndpointIdentityProbe
    {
        public bool Called { get; private set; }
        public Task<EndpointIdentityProbeResult> ProbeAsync(string hostname, CancellationToken cancellationToken)
        {
            Called = true;
            return Task.FromResult(result);
        }
    }
}
