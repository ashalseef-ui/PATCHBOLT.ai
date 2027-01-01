using System.Text.Json.Nodes;
using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class EndpointScanResultParserTests
{
    private const string ValidPayload = """
        {
          "schemaVersion": 3,
          "ok": true,
          "computerName": "PC-01",
          "domain": "example.test",
          "os": "Microsoft Windows 11 Enterprise",
          "edition": "Enterprise",
          "version": "10.0.26100",
          "build": "26100",
          "architecture": "x64",
          "scanMode": "Online",
          "collectedUtc": "2027-01-01T10:00:00Z",
          "pending": false,
          "ip": "10.20.1.15",
          "subnet": "10.20.1.0/24",
          "loggeduser": "EXAMPLE\\alice",
          "updates": [
            { "kb": "KB5030001", "title": "Security Update", "severity": "Important", "updateId": "12345678-1234-1234-1234-123456789abc", "revisionNumber": 3 },
            { "kb": "KB2267602", "title": "Security Intelligence Update", "severity": "", "updateId": "87654321-4321-4321-4321-cba987654321", "revisionNumber": 1 }
          ],
          "updatePolicy": {
            "status": "Managed source configured",
            "serviceState": "Running",
            "serviceStartMode": "Manual",
            "useWsus": true,
            "executionIdentity": "EXAMPLE\\gmsa-patchbolt$",
            "executionTokenElevated": true,
            "automaticUpdatesDisabled": false,
            "windowsUpdateAccessDisabled": false
          }
        }
        """;

    [Fact]
    public void Parses_complete_scan_facts_and_policy_as_separate_fields()
    {
        var result = EndpointScanResultParser.Parse(ValidPayload);

        Assert.Equal("PC-01", result.ComputerName);
        Assert.Equal("Microsoft Windows 11 Enterprise", result.OperatingSystem);
        Assert.Equal("Enterprise", result.Edition);
        Assert.Equal("10.0.26100", result.Version);
        Assert.Equal("26100", result.Build);
        Assert.Equal("x64", result.Architecture);
        Assert.Equal("Online", result.ScanMode);
        Assert.Equal(DateTimeOffset.Parse("2027-01-01T10:00:00Z"), result.CollectedUtc);
        Assert.False(result.PendingReboot);
        Assert.Equal(2, result.Updates.Count);
        Assert.Equal("KB2267602", result.Updates[1].KnowledgeBase);
        Assert.Equal("Security Intelligence Update", result.Updates[1].Title);
        Assert.Equal("12345678-1234-1234-1234-123456789abc", result.Updates[0].UpdateId);
        Assert.Equal(3, result.Updates[0].RevisionNumber);
        Assert.True(result.UpdatePolicy!.UseWsus);
        Assert.Equal("EXAMPLE\\gmsa-patchbolt$", result.UpdatePolicy.ExecutionIdentity);
    }

    [Fact]
    public void Accepts_v2_payloads_without_wua_identity_for_legacy_compatibility()
    {
        var payload = JsonNode.Parse(ValidPayload)!.AsObject();
        payload["schemaVersion"] = 2;
        foreach (var update in payload["updates"]!.AsArray())
        {
            update!.AsObject().Remove("updateId");
            update.AsObject().Remove("revisionNumber");
        }

        var result = EndpointScanResultParser.Parse(payload.ToJsonString());

        Assert.Null(result.Updates[0].UpdateId);
        Assert.Null(result.Updates[0].RevisionNumber);
    }

    [Fact]
    public void Requires_exact_wua_update_identity_and_revision_in_v3_payloads()
    {
        var missingId = JsonNode.Parse(ValidPayload)!.AsObject();
        missingId["updates"]![0]!["updateId"] = null;
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(missingId.ToJsonString()));

        var invalidRevision = JsonNode.Parse(ValidPayload)!.AsObject();
        invalidRevision["updates"]![0]!["revisionNumber"] = 0;
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(invalidRevision.ToJsonString()));

        var invalidId = JsonNode.Parse(ValidPayload)!.AsObject();
        invalidId["updates"]![0]!["updateId"] = "not-a-guid";
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(invalidId.ToJsonString()));
    }

    [Fact]
    public void Accepts_legacy_v1_payload_but_marks_architecture_unknown()
    {
        var payload = JsonNode.Parse(ValidPayload)!.AsObject();
        payload["schemaVersion"] = 1;
        payload.Remove("architecture");

        var result = EndpointScanResultParser.Parse(payload.ToJsonString());

        Assert.Equal("Unknown", result.Architecture);
    }

    [Fact]
    public void Requires_supported_architecture_in_v2_payloads()
    {
        var missing = JsonNode.Parse(ValidPayload)!.AsObject();
        missing.Remove("architecture");
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(missing.ToJsonString()));

        var unsupported = JsonNode.Parse(ValidPayload)!.AsObject();
        unsupported["architecture"] = "mips";
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(unsupported.ToJsonString()));
    }

    [Fact]
    public void Rejects_failed_scan_instead_of_treating_it_as_empty_success()
    {
        var payload = ValidPayload.Replace("\"ok\": true", "\"ok\": false", StringComparison.Ordinal);
        Assert.Throws<InvalidOperationException>(() => EndpointScanResultParser.Parse(payload));
    }

    [Fact]
    public void Requires_os_edition_version_build_and_timestamp()
    {
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(
            ValidPayload.Replace("\"edition\": \"Enterprise\",", "", StringComparison.Ordinal)));
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(
            ValidPayload.Replace("\"build\": \"26100\"", "\"build\": \"unknown\"", StringComparison.Ordinal)));
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(
            ValidPayload.Replace("\"collectedUtc\": \"2027-01-01T10:00:00Z\"", "\"collectedUtc\": \"2027-01-01T10:00:00\"", StringComparison.Ordinal)));
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(
            ValidPayload.Replace("\"scanMode\": \"Online\"", "\"scanMode\": \"Unknown\"", StringComparison.Ordinal)));
    }

    [Fact]
    public void Rejects_duplicate_properties_in_root_update_and_policy_objects()
    {
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(
            ValidPayload.Replace("\"computerName\": \"PC-01\",", "\"computerName\": \"PC-01\", \"computerName\": \"PC-02\",", StringComparison.Ordinal)));
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(
            ValidPayload.Replace("\"title\": \"Security Update\",", "\"title\": \"Security Update\", \"title\": \"Other\",", StringComparison.Ordinal)));
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(
            ValidPayload.Replace("\"useWsus\": true,", "\"useWsus\": true, \"useWsus\": false,", StringComparison.Ordinal)));
    }

    [Fact]
    public void Rejects_invalid_names_oversized_fields_and_oversized_payloads()
    {
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(
            ValidPayload.Replace("\"computerName\": \"PC-01\"", "\"computerName\": \"../PC-01\"", StringComparison.Ordinal)));
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(
            ValidPayload.Replace("\"title\": \"Security Update\"", $"\"title\": \"{new string('x', 513)}\"", StringComparison.Ordinal)));
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(new string('x', 1024 * 1024 + 1)));
    }

    [Fact]
    public void Rejects_missing_or_invalid_update_collection_and_policy_types()
    {
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(
            ValidPayload.Replace("\"updates\": [", "\"updates\": null,", StringComparison.Ordinal)));
        Assert.Throws<FormatException>(() => EndpointScanResultParser.Parse(
            ValidPayload.Replace("\"useWsus\": true", "\"useWsus\": \"yes\"", StringComparison.Ordinal)));
    }

    [Fact]
    public void Normalizes_collection_time_to_utc_and_allows_policy_to_be_absent()
    {
        var payload = JsonNode.Parse(ValidPayload)!.AsObject();
        payload.Remove("updatePolicy");
        payload["collectedUtc"] = "2027-01-01T13:00:00+03:00";

        var result = EndpointScanResultParser.Parse(payload.ToJsonString());

        Assert.Equal(DateTimeOffset.Parse("2027-01-01T10:00:00Z"), result.CollectedUtc);
        Assert.Null(result.UpdatePolicy);
    }
}
