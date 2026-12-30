namespace PatchBolt.Core;

public sealed record Device(
    string Hostname,
    string OperatingSystem,
    string IpAddress,
    string Subnet,
    string Status,
    DateTimeOffset? LastScanUtc);

public sealed record DashboardSummary(
    int TotalDevices,
    int CompliantDevices,
    int DevicesWithMissingPatches,
    int FailedDevices,
    DateTimeOffset GeneratedAtUtc);
