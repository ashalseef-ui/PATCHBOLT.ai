using PatchBolt.Application;
using PatchBolt.Core;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class EndpointIdentityVerificationServiceTests
{
    private const string Host = "PC-01";
    private const string AdGuid = "11111111-2222-3333-4444-555555555555";
    private const string Hardware = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    private const string Machine = "99999999-8888-7777-6666-555555555555";

    [Fact]
    public async Task Verification_requeries_directory_before_endpoint_probe_and_returns_verified_only_on_both_matches()
    {
        var directory = new FakeDirectory(new(Host, AdGuid, "example.test", "CN=PC-01,OU=Workstations,DC=example,DC=test"));
        var baseline = new FakeBaselineRepository(new(1, Host, AdGuid, Hardware, Machine,
            "EXAMPLE\\admin", DateTimeOffset.UtcNow, "Current"));
        var probe = new FakeProbe(new(Host, "example.test", Hardware, Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityVerificationService(directory, Inventory(AdGuid), baseline, probe);

        var result = await service.VerifyAsync(Host, "OU=Workstations,DC=example,DC=test", CancellationToken.None);

        Assert.Equal(EndpointIdentityDecision.Verified, result.Decision);
        Assert.Equal(AdGuid, result.CurrentAdObjectGuid);
        Assert.Equal(1, result.BaselineId);
        Assert.True(directory.Called);
        Assert.True(probe.Called);
    }

    [Fact]
    public async Task Verification_does_not_contact_endpoint_when_directory_identity_changed()
    {
        var directory = new FakeDirectory(new(Host, Guid.NewGuid().ToString("D"), "example.test", "CN=PC-01,DC=example,DC=test"));
        var baseline = new FakeBaselineRepository(new(1, Host, AdGuid, Hardware, Machine,
            "EXAMPLE\\admin", DateTimeOffset.UtcNow, "Current"));
        var probe = new FakeProbe(new(Host, "example.test", Hardware, Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityVerificationService(directory, Inventory(AdGuid), baseline, probe);

        var result = await service.VerifyAsync(Host, "", CancellationToken.None);

        Assert.Equal(EndpointIdentityDecision.Mismatch, result.Decision);
        Assert.False(probe.Called);
    }

    [Fact]
    public async Task Verification_rejects_directory_result_for_a_different_hostname()
    {
        var directory = new FakeDirectory(new("PC-OTHER", AdGuid, "example.test", "CN=PC-OTHER,DC=example,DC=test"));
        var baseline = new FakeBaselineRepository(new(1, Host, AdGuid, Hardware, Machine,
            "EXAMPLE\\\\admin", DateTimeOffset.UtcNow, "Current"));
        var probe = new FakeProbe(new(Host, "example.test", Hardware, Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityVerificationService(directory, Inventory(AdGuid), baseline, probe);

        var result = await service.VerifyAsync(Host, "", CancellationToken.None);

        Assert.Equal(EndpointIdentityDecision.Mismatch, result.Decision);
        Assert.False(probe.Called);
    }

    [Fact]
    public async Task Verification_fails_closed_when_directory_domain_is_missing()
    {
        var directory = new FakeDirectory(new(Host, AdGuid, "", "CN=PC-01,DC=example,DC=test"));
        var baseline = new FakeBaselineRepository(new(1, Host, AdGuid, Hardware, Machine,
            "EXAMPLE\\admin", DateTimeOffset.UtcNow, "Current"));
        var probe = new FakeProbe(new(Host, "example.test", Hardware, Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityVerificationService(directory, Inventory(AdGuid), baseline, probe);

        var result = await service.VerifyAsync(Host, "", CancellationToken.None);

        Assert.Equal(EndpointIdentityDecision.Unverifiable, result.Decision);
        Assert.False(probe.Called);
    }

    [Fact]
    public async Task Verification_requires_enrollment_when_no_approved_baseline_exists()
    {
        var directory = new FakeDirectory(new(Host, AdGuid, "example.test", "CN=PC-01,DC=example,DC=test"));
        var probe = new FakeProbe(new(Host, "example.test", Hardware, Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityVerificationService(directory, Inventory(AdGuid), new FakeBaselineRepository(null), probe);

        var result = await service.VerifyAsync(Host, "", CancellationToken.None);

        Assert.Equal(EndpointIdentityDecision.EnrollmentRequired, result.Decision);
        Assert.False(probe.Called);
    }

    [Fact]
    public async Task Verification_fails_closed_when_directory_object_is_missing()
    {
        var probe = new FakeProbe(new(Host, "example.test", Hardware, Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityVerificationService(new FakeDirectory(null), Inventory(AdGuid),
            new FakeBaselineRepository(null), probe);

        var result = await service.VerifyAsync(Host, "", CancellationToken.None);

        Assert.Equal(EndpointIdentityDecision.Mismatch, result.Decision);
        Assert.False(probe.Called);
    }

    [Fact]
    public async Task Verification_discards_probe_if_AD_identity_changes_while_probe_is_running()
    {
        var directory = new SequenceDirectory(
            new CurrentDirectoryEndpointIdentity(Host, AdGuid, "example.test", "CN=PC-01,DC=example,DC=test"),
            new CurrentDirectoryEndpointIdentity(Host, Guid.NewGuid().ToString("D"), "example.test", "CN=PC-01,DC=example,DC=test"));
        var baseline = new FakeBaselineRepository(new(1, Host, AdGuid, Hardware, Machine,
            "EXAMPLE\\\\admin", DateTimeOffset.UtcNow, "Current"));
        var probe = new FakeProbe(new(Host, "example.test", Hardware, Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityVerificationService(directory, Inventory(AdGuid), baseline, probe);

        var result = await service.VerifyAsync(Host, "", CancellationToken.None);

        Assert.Equal(EndpointIdentityDecision.Mismatch, result.Decision);
        Assert.True(probe.Called);
        Assert.Equal(2, directory.Calls);
    }

    [Fact]
    public async Task Verification_does_not_probe_when_imported_inventory_is_stale_or_unmatched()
    {
        var directory = new FakeDirectory(new(Host, AdGuid, "example.test", "CN=PC-01,DC=example,DC=test"));
        var baseline = new FakeBaselineRepository(new(1, Host, AdGuid, Hardware, Machine,
            "EXAMPLE\\\\admin", DateTimeOffset.UtcNow, "Current"));
        var probe = new FakeProbe(new(Host, "example.test", Hardware, Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityVerificationService(directory, Inventory(Guid.NewGuid().ToString("D")), baseline, probe);

        var result = await service.VerifyAsync(Host, "", CancellationToken.None);

        Assert.Equal(EndpointIdentityDecision.Mismatch, result.Decision);
        Assert.False(probe.Called);
    }

    [Fact]
    public async Task Verification_rejects_invalid_hostnames_before_directory_or_endpoint_access()
    {
        var directory = new FakeDirectory(null);
        var probe = new FakeProbe(new(Host, "example.test", Hardware, Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityVerificationService(directory, Inventory(AdGuid), new FakeBaselineRepository(null), probe);

        await Assert.ThrowsAsync<ArgumentException>(() => service.VerifyAsync("../PC-01", "", CancellationToken.None));
        Assert.False(directory.Called);
        Assert.False(probe.Called);
    }


    [Fact]
    public async Task Verification_discards_probe_if_approved_baseline_is_retired_during_probe()
    {
        var directory = new FakeDirectory(new(Host, AdGuid, "example.test", "CN=PC-01,DC=example,DC=test"));
        var baseline = new SequenceBaselineRepository(
            new ApprovedEndpointIdentityBaseline(1, Host, AdGuid, Hardware, Machine,
                "EXAMPLE\\admin", DateTimeOffset.UtcNow, "Current"),
            null);
        var probe = new FakeProbe(new(Host, "example.test", Hardware, Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityVerificationService(directory, Inventory(AdGuid), baseline, probe);

        var result = await service.VerifyAsync(Host, "", CancellationToken.None);

        Assert.Equal(EndpointIdentityDecision.Mismatch, result.Decision);
        Assert.True(probe.Called);
        Assert.Equal(2, baseline.Calls);
        Assert.Contains("baseline changed or was retired", result.Reason);
    }

    [Fact]
    public async Task Verification_discards_probe_if_baseline_is_replaced_during_probe()
    {
        var directory = new FakeDirectory(new(Host, AdGuid, "example.test", "CN=PC-01,DC=example,DC=test"));
        var baseline = new SequenceBaselineRepository(
            new ApprovedEndpointIdentityBaseline(1, Host, AdGuid, Hardware, Machine,
                "EXAMPLE\\admin", DateTimeOffset.UtcNow, "Current"),
            new ApprovedEndpointIdentityBaseline(2, Host, AdGuid, Hardware, Machine,
                "EXAMPLE\\admin2", DateTimeOffset.UtcNow, "Current"));
        var probe = new FakeProbe(new(Host, "example.test", Hardware, Machine, DateTimeOffset.UtcNow));
        var service = new EndpointIdentityVerificationService(directory, Inventory(AdGuid), baseline, probe);

        var result = await service.VerifyAsync(Host, "", CancellationToken.None);

        Assert.Equal(EndpointIdentityDecision.Mismatch, result.Decision);
        Assert.True(probe.Called);
        Assert.Equal(2, baseline.Calls);
    }

    private static FakeInventory Inventory(string guid) => new(new Device(
        Host, "Windows 11", "", "", "Unknown", null, guid, "", null, "AD identity matched"));

    private sealed class FakeInventory : IDeviceReadRepository
    {
        private readonly IReadOnlyList<PatchBolt.Core.Device> _devices;
        public FakeInventory(params PatchBolt.Core.Device[] devices) => _devices = devices;
        public Task<IReadOnlyList<PatchBolt.Core.Device>> GetDevicesAsync(DeviceFilter? filter, CancellationToken cancellationToken) =>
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

    private sealed class FakeDirectory(CurrentDirectoryEndpointIdentity? identity) : IActiveDirectoryIdentityReader
    {
        public bool Called { get; private set; }
        public Task<CurrentDirectoryEndpointIdentity?> ReadCurrentAsync(string hostname, string searchBase, CancellationToken cancellationToken)
        {
            Called = true;
            Assert.Equal(Host, hostname);
            return Task.FromResult(identity);
        }
    }

    private sealed class SequenceBaselineRepository(params ApprovedEndpointIdentityBaseline?[] baselines) : IEndpointIdentityBaselineRepository
    {
        private int _calls;
        public int Calls => _calls;
        public Task<ApprovedEndpointIdentityBaseline?> GetCurrentAsync(string hostname, CancellationToken cancellationToken)
        {
            var index = Interlocked.Increment(ref _calls) - 1;
            return Task.FromResult(index < baselines.Length ? baselines[index] : baselines.LastOrDefault());
        }
        public Task<ApprovedEndpointIdentityBaseline> ApproveAsync(EndpointIdentityBaselineApproval approval, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
        public Task<bool> RetireAsync(string hostname, string expectedAdObjectGuid, string actor, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }

    private sealed class FakeBaselineRepository(ApprovedEndpointIdentityBaseline? baseline) : IEndpointIdentityBaselineRepository
    {
        public Task<ApprovedEndpointIdentityBaseline?> GetCurrentAsync(string hostname, CancellationToken cancellationToken) =>
            Task.FromResult(baseline);
        public Task<ApprovedEndpointIdentityBaseline> ApproveAsync(EndpointIdentityBaselineApproval approval, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
        public Task<bool> RetireAsync(string hostname, string expectedAdObjectGuid, string actor, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }

    private sealed class FakeProbe(EndpointIdentityProbeResult result) : IEndpointIdentityProbe
    {
        public bool Called { get; private set; }
        public Task<EndpointIdentityProbeResult> ProbeAsync(string hostname, CancellationToken cancellationToken)
        {
            Called = true;
            Assert.Equal(Host, hostname);
            return Task.FromResult(result);
        }
    }
}
