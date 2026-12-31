using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class EndpointIdentityProbeTests
{
    private const string AdGuid = "11111111-2222-3333-4444-555555555555";
    private const string Hardware = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    private const string Machine = "99999999-8888-7777-6666-555555555555";

    [Fact]
    public void Parser_preserves_hardware_and_machine_guid_as_separate_evidence()
    {
        var result = EndpointIdentityProbeParser.Parse($$"""
            {"schemaVersion":1,"computerName":"PC-01","domain":"example.test",
             "hardwareUuid":"{{Hardware}}","machineGuid":"{{Machine}}","collectedUtc":"2026-12-30T12:00:00Z"}
            """);
        Assert.Equal("PC-01", result.ComputerName);
        Assert.Equal("example.test", result.Domain);
        Assert.Equal(Hardware, result.HardwareUuid);
        Assert.Equal(Machine, result.MachineGuid);
    }

    [Fact]
    public void Parser_rejects_unsupported_schema_and_invalid_computer_name()
    {
        Assert.Throws<FormatException>(() => EndpointIdentityProbeParser.Parse(
            """{"schemaVersion":2,"computerName":"PC-01","domain":"example.test","collectedUtc":"2026-12-30T12:00:00Z"}"""));
        Assert.Throws<FormatException>(() => EndpointIdentityProbeParser.Parse(
            """{"schemaVersion":1,"computerName":"../PC-01","domain":"example.test","collectedUtc":"2026-12-30T12:00:00Z"}"""));
    }

    [Fact]
    public void Parser_requires_an_explicit_timezone_for_collection_timestamp()
    {
        Assert.Throws<FormatException>(() => EndpointIdentityProbeParser.Parse(
            """{"schemaVersion":1,"computerName":"PC-01","domain":"example.test","collectedUtc":"2026-12-30T12:00:00"}"""));

        var offset = EndpointIdentityProbeParser.Parse(
            """{"schemaVersion":1,"computerName":"PC-01","domain":"example.test","collectedUtc":"2026-12-30T15:00:00+03:00"}""");
        Assert.Equal(DateTimeOffset.Parse("2026-12-30T12:00:00Z"), offset.CollectedUtc);
    }

    [Fact]
    public void Parser_rejects_duplicate_property_names()
    {
        Assert.Throws<FormatException>(() => EndpointIdentityProbeParser.Parse(
            """{"schemaVersion":1,"computerName":"PC-01","computerName":"PC-02","domain":"example.test","collectedUtc":"2026-12-30T12:00:00Z"}"""));
        Assert.Throws<FormatException>(() => EndpointIdentityProbeParser.Parse(
            """{"schemaVersion":1,"computerName":"PC-01","domain":"example.test","hardwareUuid":null,"hardwareUuid":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee","collectedUtc":"2026-12-30T12:00:00Z"}"""));
    }

    [Fact]
    public void Parser_rejects_oversized_or_malformed_payload()
    {
        Assert.Throws<FormatException>(() => EndpointIdentityProbeParser.Parse("{"));
        Assert.Throws<FormatException>(() => EndpointIdentityProbeParser.Parse(new string('x', 16 * 1024 + 1)));
    }

    [Fact]
    public void Placeholder_hardware_uuid_is_not_promoted_and_machine_guid_remains_weak()
    {
        var result = EndpointIdentityProbeParser.Parse($$"""
            {"schemaVersion":1,"computerName":"PC-01","domain":"example.test",
             "hardwareUuid":"03000200-0400-0500-0006-000700080009","machineGuid":"{{Machine}}",
             "collectedUtc":"2026-12-30T12:00:00Z"}
            """);
        Assert.Null(result.HardwareUuid);
        Assert.Equal(Machine, result.MachineGuid);
    }

    [Fact]
    public void Assessment_uses_server_supplied_current_ad_guid_and_checks_domain()
    {
        var baseline = new EndpointIdentityBaseline("PC-01", AdGuid, Hardware, Machine);
        var probe = new EndpointIdentityProbeResult("PC-01", "example.test", Hardware, Machine, DateTimeOffset.UtcNow);

        var verified = EndpointIdentityProbeAssessmentRules.Assess(baseline, AdGuid, "example.test", probe);
        Assert.Equal(EndpointIdentityDecision.Verified, verified.Decision);

        var wrongDomain = EndpointIdentityProbeAssessmentRules.Assess(baseline, AdGuid, "other.test", probe);
        Assert.Equal(EndpointIdentityDecision.Mismatch, wrongDomain.Decision);

        var changedDirectoryIdentity = EndpointIdentityProbeAssessmentRules.Assess(
            baseline, Guid.NewGuid().ToString("D"), "example.test", probe);
        Assert.Equal(EndpointIdentityDecision.Mismatch, changedDirectoryIdentity.Decision);
    }

    [Fact]
    public void Assessment_rejects_stale_or_implausibly_future_probe_results()
    {
        var baseline = new EndpointIdentityBaseline("PC-01", AdGuid, Hardware, Machine);
        var now = new DateTimeOffset(2026, 12, 30, 12, 0, 0, TimeSpan.Zero);
        var stale = new EndpointIdentityProbeResult("PC-01", "example.test", Hardware, Machine, now.AddMinutes(-6));
        var future = new EndpointIdentityProbeResult("PC-01", "example.test", Hardware, Machine, now.AddMinutes(3));

        Assert.Equal(EndpointIdentityDecision.Unverifiable,
            EndpointIdentityProbeAssessmentRules.Assess(baseline, AdGuid, "example.test", stale, now).Decision);
        Assert.Equal(EndpointIdentityDecision.Unverifiable,
            EndpointIdentityProbeAssessmentRules.Assess(baseline, AdGuid, "example.test", future, now).Decision);
    }

    [Fact]
    public void Script_is_fixed_read_only_and_keeps_machine_guid_separate()
    {
        var script = PowerShellEndpointIdentityProbeScript.Create();
        Assert.Contains("Get-WmiObject -Class Win32_ComputerSystemProduct", script);
        Assert.Contains("""Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Cryptography'""", script);
        Assert.Contains("hardwareUuid = $hardwareUuid", script);
        Assert.Contains("machineGuid = $machineGuid", script);
        Assert.DoesNotContain("Set-Item", script);
        Assert.DoesNotContain("New-Item", script);
        Assert.DoesNotContain("Remove-Item", script);
        Assert.DoesNotContain("Set-Service", script);
        Assert.DoesNotContain("Register-ScheduledTask", script);
        Assert.DoesNotContain("schtasks.exe", script);
    }
}
