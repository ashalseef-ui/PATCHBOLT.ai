namespace PatchBolt.Core;

public sealed record Device(
    string Hostname,
    string OperatingSystem,
    string IpAddress,
    string Subnet,
    string Status,
    DateTimeOffset? LastScanUtc,
    string ObjectGuid = "",
    string DistinguishedName = "",
    DateTimeOffset? LastDiscoveredUtc = null,
    string IdentityStatus = "Unverified",
    string OperatingSystemVersion = "", string Role = "Unknown");

public sealed record DashboardSummary(
    int TotalDevices,
    int CompliantDevices,
    int DevicesWithMissingPatches,
    int FailedDevices,
    DateTimeOffset GeneratedAtUtc);
