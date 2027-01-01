using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class PackageApplicabilityRulesTests
{
    private static readonly DateTimeOffset Now = new(2027, 1, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly EndpointApplicabilityProfile Endpoint =
        new("Windows 11", "Enterprise", "x64", "26100");
    private static readonly string Hash = new('A', 64);
    private static ValidatedPackageApplicabilityEvidence Evidence(
        string? hash = null, string update = "KB5070001", string product = "Windows 11",
        string edition = "Enterprise", string architecture = "x64", int minimumBuild = 22000,
        int maximumBuild = 27999, string source = "https://updates.example.test/evidence/KB5070001",
        DateTimeOffset? retrieved = null) =>
        new(hash ?? Hash, update, product, edition, architecture, minimumBuild,
            maximumBuild, source, retrieved ?? Now.AddHours(-1));

    [Fact]
    public void Exact_validated_match_is_applicable()
    {
        var result = Evaluate();
        Assert.Equal(PackageApplicabilityStatus.Applicable, result.Status);
        Assert.True(result.MayProceed);
    }

    [Fact]
    public void Missing_evidence_is_blocked()
    {
        var result = PackageApplicabilityRules.Evaluate(Endpoint, Hash, "KB5070001", null, Now, TimeSpan.FromHours(24));
        Assert.Equal("ApplicabilityEvidenceMissing", result.Code);
        Assert.False(result.MayProceed);
    }

    [Theory]
    [InlineData("WindowsProductMismatch", "Windows 10", "Enterprise", "x64", "26100")]
    [InlineData("WindowsEditionMismatch", "Windows 11", "Pro", "x64", "26100")]
    [InlineData("ArchitectureMismatch", "Windows 11", "Enterprise", "arm64", "26100")]
    [InlineData("WindowsBuildOutOfRange", "Windows 11", "Enterprise", "x64", "19045")]
    public void Endpoint_mismatch_is_not_applicable(
        string expectedCode, string product, string edition, string architecture, string build)
    {
        var result = Evaluate(endpoint: new EndpointApplicabilityProfile(product, edition, architecture, build));
        Assert.Equal(PackageApplicabilityStatus.NotApplicable, result.Status);
        Assert.Equal(expectedCode, result.Code);
    }

    [Fact]
    public void Evidence_for_another_package_is_not_applicable()
    {
        var result = Evaluate(evidence: Evidence(hash: new string('B', 64)));
        Assert.Equal("PackageEvidenceMismatch", result.Code);
    }

    [Fact]
    public void Evidence_for_another_update_is_not_applicable()
    {
        var result = Evaluate(evidence: Evidence(update: "KB5070002"));
        Assert.Equal("UpdateIdentityMismatch", result.Code);
    }

    [Fact]
    public void Stale_evidence_is_blocked()
    {
        var result = Evaluate(evidence: Evidence(retrieved: Now.AddDays(-2)));
        Assert.Equal("ApplicabilityEvidenceStale", result.Code);
    }

    [Fact]
    public void Non_https_provenance_is_blocked()
    {
        var result = Evaluate(evidence: Evidence(source: "file:///tmp/evidence.json"));
        Assert.Equal("ApplicabilityEvidenceInvalid", result.Code);
    }

    [Fact]
    public void Missing_architecture_is_blocked_not_guessed()
    {
        var result = Evaluate(endpoint: Endpoint with { Architecture = "" });
        Assert.Equal("EndpointProfileIncomplete", result.Code);
    }

    [Fact]
    public void Unknown_endpoint_architecture_or_edition_is_blocked()
    {
        Assert.Equal("EndpointProfileIncomplete",
            Evaluate(endpoint: Endpoint with { Architecture = "Unknown" }).Code);
        Assert.Equal("EndpointProfileIncomplete",
            Evaluate(endpoint: Endpoint with { Edition = "Unknown" }).Code);
    }

    [Fact]
    public void Unknown_evidence_architecture_or_edition_is_blocked()
    {
        Assert.Equal("ApplicabilityEvidenceInvalid",
            Evaluate(evidence: Evidence(architecture: "Unknown")).Code);
        Assert.Equal("ApplicabilityEvidenceInvalid",
            Evaluate(evidence: Evidence(edition: "Unknown")).Code);
    }

    [Fact]
    public void Future_evidence_timestamp_is_blocked()
    {
        var result = Evaluate(evidence: Evidence(retrieved: Now.AddMinutes(10)));
        Assert.Equal("ApplicabilityEvidenceTimestampInvalid", result.Code);
    }

    private static PackageApplicabilityAssessment Evaluate(
        EndpointApplicabilityProfile? endpoint = null,
        string? packageSha256 = null,
        string? updateIdentity = null,
        ValidatedPackageApplicabilityEvidence? evidence = null) =>
        PackageApplicabilityRules.Evaluate(
            endpoint ?? Endpoint,
            packageSha256 ?? Hash,
            updateIdentity ?? "KB5070001",
            evidence ?? Evidence(),
            Now,
            TimeSpan.FromHours(24));
}