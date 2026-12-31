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
    string OperatingSystemVersion = "", string Role = "Unknown")
{
    public string LifecycleStatus { get; init; } = "Unknown";
    public DateOnly? LifecycleSupportEndDate { get; init; }
    public string LifecycleMessage { get; init; } = "Lifecycle has not been assessed.";
    public string LifecycleEvidence { get; init; } = "Based on AD-reported OS data; live endpoint verification is pending.";
}

public sealed record DashboardSummary(
    int TotalDevices,
    int CompliantDevices,
    int DevicesWithMissingPatches,
    int FailedDevices,
    DateTimeOffset GeneratedAtUtc);
