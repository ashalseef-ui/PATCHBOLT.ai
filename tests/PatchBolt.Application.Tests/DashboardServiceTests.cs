using PatchBolt.Application;
using PatchBolt.Core;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class DashboardServiceTests
{
    [Fact]
    public async Task Summary_counts_known_statuses_case_insensitively()
    {
        var repository = new FakeDeviceRepository(
            new Device("PC-01", "Windows 11", "10.0.0.1", "10.0.0.0/24", "Compliant", null),
            new Device("PC-02", "Windows 10", "10.0.0.2", "10.0.0.0/24", "missing patches", null),
            new Device("PC-03", "Windows 11", "10.1.0.3", "10.1.0.0/24", "Failed", null),
            new Device("PC-04", "Windows 11", "10.1.0.4", "10.1.0.0/24", "Unknown", null));
        var summary = await new DashboardService(repository).GetSummaryAsync(CancellationToken.None);
        Assert.Equal(4, summary.TotalDevices);
        Assert.Equal(1, summary.CompliantDevices);
        Assert.Equal(1, summary.DevicesWithMissingPatches);
        Assert.Equal(1, summary.FailedDevices);
    }

    [Fact]
    public async Task Empty_inventory_returns_zero_counts()
    {
        var summary = await new DashboardService(new FakeDeviceRepository()).GetSummaryAsync(CancellationToken.None);
        Assert.Equal(0, summary.TotalDevices);
        Assert.Equal(0, summary.CompliantDevices);
        Assert.Equal(0, summary.DevicesWithMissingPatches);
        Assert.Equal(0, summary.FailedDevices);
    }

    [Fact]
    public async Task Device_filters_are_case_insensitive_and_composable()
    {
        var service = new DashboardService(new FakeDeviceRepository(
            new Device("PC-01", "Windows 11 Enterprise", "10.0.0.1", "10.0.0.0/24", "Unknown", null, IdentityStatus: "Unverified"),
            new Device("SRV-01", "Windows Server 2022", "10.1.0.2", "10.1.0.0/24", "Unknown", null, IdentityStatus: "Unverified"),
            new Device("PC-02", "Windows 10", "10.0.0.3", "10.0.0.0/24", "Failed", null, IdentityStatus: "Verified")));
        var result = await service.GetDevicesAsync(new DeviceFilter("pc", "windows 11", "10.0", "unknown", "unverified"), CancellationToken.None);
        Assert.Equal("PC-01", Assert.Single(result).Hostname);
    }

    [Fact]
    public async Task Empty_filters_return_all_devices_in_hostname_order()
    {
        var service = new DashboardService(new FakeDeviceRepository(
            new Device("PC-02", "Windows 11", "", "", "Unknown", null),
            new Device("PC-01", "Windows 10", "", "", "Unknown", null)));
        var result = await service.GetDevicesAsync(new DeviceFilter(), CancellationToken.None);
        Assert.Equal(new[] { "PC-01", "PC-02" }, result.Select(x => x.Hostname));
    }

    [Fact]
    public async Task Inventory_includes_lifecycle_assessment_and_marks_ad_evidence_unverified()
    {
        var service = new DashboardService(new FakeDeviceRepository(
            new Device("PC-PRO", "Windows 11 Pro", "", "", "Unknown", null,
                OperatingSystemVersion: "10.0 (26100)"),
            new Device("PC-ENT", "Windows 11 Enterprise", "", "", "Unknown", null,
                OperatingSystemVersion: "10.0 (26100)"),
            new Device("PC-UNKNOWN", "Windows 11 Enterprise", "", "", "Unknown", null,
                OperatingSystemVersion: "unrecognized")));

        var result = await service.GetDevicesAsync(new DeviceFilter(), CancellationToken.None);
        var pro = Assert.Single(result, x => x.Hostname == "PC-PRO");
        var enterprise = Assert.Single(result, x => x.Hostname == "PC-ENT");
        var unknown = Assert.Single(result, x => x.Hostname == "PC-UNKNOWN");

        Assert.Equal("EndOfSupport", pro.LifecycleStatus);
        Assert.Equal("Supported", enterprise.LifecycleStatus);
        Assert.Equal("Unknown", unknown.LifecycleStatus);
        Assert.Contains("AD-reported", pro.LifecycleEvidence);
        Assert.Contains("live endpoint verification is pending", pro.LifecycleEvidence);
    }

    [Fact]
    public async Task Device_filter_is_forwarded_to_repository()
    {
        var repository = new FakeDeviceRepository();
        var filter = new DeviceFilter("server", "Windows Server", "10.2", "Unknown", "Unverified");

        await new DashboardService(repository).GetDevicesAsync(filter, CancellationToken.None);

        Assert.Same(filter, repository.LastFilter);
    }


    [Fact]
    public async Task Inventory_uses_active_catalogue_for_exact_windows_client_match()
    {
        var catalog = new FakeLifecycleCatalogReader(
            new LifecycleCatalogEntry("Windows 11", "Enterprise", "24H2", "Fixed",
                null, new DateOnly(2027, 10, 12), null, null),
            new LifecycleCatalogEntry("Windows 11", "Pro", "24H2", "Fixed",
                null, new DateOnly(2026, 10, 13), null, null));
        var service = new DashboardService(new FakeDeviceRepository(
            new Device("PC-ENT", "Windows 11 Enterprise", "", "", "Unknown", null,
                OperatingSystemVersion: "10.0 (26100)"),
            new Device("PC-PRO", "Windows 11 Pro", "", "", "Unknown", null,
                OperatingSystemVersion: "10.0 (26100)")), catalog);

        var result = await service.GetDevicesAsync(new DeviceFilter(), CancellationToken.None);

        Assert.Equal(new DateOnly(2027, 10, 12), Assert.Single(result, x => x.Hostname == "PC-ENT").LifecycleSupportEndDate);
        Assert.Equal(new DateOnly(2026, 10, 13), Assert.Single(result, x => x.Hostname == "PC-PRO").LifecycleSupportEndDate);
    }

    [Fact]
    public async Task Inventory_marks_unmatched_active_catalogue_record_for_review_instead_of_using_old_rule()
    {
        var catalog = new FakeLifecycleCatalogReader(
            new LifecycleCatalogEntry("Windows 11", "Enterprise", "24H2", "Fixed",
                null, new DateOnly(2027, 10, 12), null, null));
        var service = new DashboardService(new FakeDeviceRepository(
            new Device("PC-UNKNOWN", "Windows 11 Enterprise", "", "", "Unknown", null,
                OperatingSystemVersion: "10.0 (99999)")), catalog);

        var result = await service.GetDevicesAsync(new DeviceFilter(), CancellationToken.None);

        Assert.Equal("SpecialLifecycleReview", Assert.Single(result).LifecycleStatus);
        Assert.Contains("build-to-release mapping is not recognized", result[0].LifecycleMessage);
    }

    private sealed class FakeLifecycleCatalogReader(params LifecycleCatalogEntry[] records) : ILifecycleCatalogReader
    {
        public Task<IReadOnlyList<LifecycleCatalogEntry>?> GetActiveRecordsAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<LifecycleCatalogEntry>?>(records);
    }

    private sealed class FakeDeviceRepository(params Device[] items) : IDeviceReadRepository
    {
        public DeviceFilter? LastFilter { get; private set; }

        public Task<IReadOnlyList<Device>> GetDevicesAsync(DeviceFilter? filter, CancellationToken cancellationToken)
        {
            LastFilter = filter;
            static bool Contains(string value, string? query) =>
                string.IsNullOrWhiteSpace(query) || value.Contains(query.Trim(), StringComparison.OrdinalIgnoreCase);
            var result = items
                .Where(d => filter is null ||
                    string.IsNullOrWhiteSpace(filter.Search) ||
                    Contains(d.Hostname, filter.Search) || Contains(d.OperatingSystem, filter.Search) ||
                    Contains(d.IpAddress, filter.Search) || Contains(d.Subnet, filter.Search))
                .Where(d => filter is null || Contains(d.OperatingSystem, filter.OperatingSystem))
                .Where(d => filter is null || Contains(d.Subnet, filter.Subnet))
                .Where(d => filter is null || Contains(d.Status, filter.Status))
                .Where(d => filter is null || Contains(d.IdentityStatus, filter.IdentityStatus))
                .OrderBy(d => d.Hostname, StringComparer.OrdinalIgnoreCase)
                .ToArray();
            return Task.FromResult<IReadOnlyList<Device>>(result);
        }
    }
}
