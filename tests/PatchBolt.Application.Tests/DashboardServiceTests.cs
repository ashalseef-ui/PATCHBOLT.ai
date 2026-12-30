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
        var service = new DashboardService(repository);

        var summary = await service.GetSummaryAsync(CancellationToken.None);

        Assert.Equal(4, summary.TotalDevices);
        Assert.Equal(1, summary.CompliantDevices);
        Assert.Equal(1, summary.DevicesWithMissingPatches);
        Assert.Equal(1, summary.FailedDevices);
    }

    [Fact]
    public async Task Empty_inventory_returns_zero_counts()
    {
        var service = new DashboardService(new FakeDeviceRepository());

        var summary = await service.GetSummaryAsync(CancellationToken.None);

        Assert.Equal(0, summary.TotalDevices);
        Assert.Equal(0, summary.CompliantDevices);
        Assert.Equal(0, summary.DevicesWithMissingPatches);
        Assert.Equal(0, summary.FailedDevices);
    }

    private sealed class FakeDeviceRepository(params Device[] items) : IDeviceReadRepository
    {
        public Task<IReadOnlyList<Device>> GetDevicesAsync(CancellationToken cancellationToken) =>
            Task.FromResult<IReadOnlyList<Device>>(items);
    }
}
