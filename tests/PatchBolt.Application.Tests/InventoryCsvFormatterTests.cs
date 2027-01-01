using PatchBolt.Application;
using PatchBolt.Core;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class InventoryCsvFormatterTests
{
    [Fact]
    public void Export_includes_inventory_identity_fields_and_neutralizes_formulas()
    {
        var device = new Device(
            "WS-01", "Windows 11 Enterprise", "10.10.1.12", "10.10.1.0/24",
            "Missing patches", DateTimeOffset.Parse("2026-12-30T10:00:00Z"),
            "11111111-2222-3333-4444-555555555555", "", null, "AD identity matched", "10.0 (26100)", "Workstation");
        var csv = System.Text.Encoding.UTF8.GetString(InventoryCsvFormatter.Format(new[] { device }));

        Assert.StartsWith("Hostname,ADReportedOperatingSystem,ADReportedOperatingSystemVersion,ScanVerifiedOperatingSystem,ScanVerifiedEdition,ScanVerifiedVersion,ScanVerifiedBuild,ScanMode,PendingReboot,MissingUpdateCount,Role,LifecycleStatus,LifecycleSupportEndDate,LifecycleMessage,LifecycleEvidence,IPAddress,Subnet,PatchStatus,LastScanUtc,AdObjectGuid,IdentityStatus", csv);
        Assert.Contains("\"WS-01\"", csv);
        Assert.Contains("\"Windows 11 Enterprise\"", csv);
        Assert.Contains("\"10.0 (26100)\"", csv);
        Assert.Contains("\"Workstation\"", csv);
        Assert.Contains("\"Unknown\"", csv);
        Assert.Contains("AD-reported OS data", csv);
        Assert.Contains("\"11111111-2222-3333-4444-555555555555\"", csv);
        Assert.Contains("\"AD identity matched\"", csv);
    }

    [Fact]
    public void Export_neutralizes_formula_like_hostnames_and_quotes_delimiters()
    {
        var device = new Device(
            "=HYPERLINK(\"https://invalid\")", "Windows 10", "", "", "Unknown",
            null, "", "", null, "Unverified");
        var csv = System.Text.Encoding.UTF8.GetString(InventoryCsvFormatter.Format(new[] { device }));

        Assert.Contains("\"'=HYPERLINK(\"\"https://invalid\"\")\"", csv);
    }

    [Fact]
    public void Export_of_empty_inventory_keeps_headers()
    {
        var csv = System.Text.Encoding.UTF8.GetString(InventoryCsvFormatter.Format(Array.Empty<Device>()));
        Assert.Contains("Hostname,ADReportedOperatingSystem,ADReportedOperatingSystemVersion,ScanVerifiedOperatingSystem,ScanVerifiedEdition,ScanVerifiedVersion,ScanVerifiedBuild,ScanMode,PendingReboot,MissingUpdateCount,Role,LifecycleStatus,LifecycleSupportEndDate,LifecycleMessage,LifecycleEvidence,IPAddress,Subnet,PatchStatus,LastScanUtc,AdObjectGuid,IdentityStatus", csv);
    }
}
