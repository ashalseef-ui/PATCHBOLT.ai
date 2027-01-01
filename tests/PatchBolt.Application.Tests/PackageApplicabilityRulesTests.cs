using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class PackageApplicabilityRulesTests
{
    private static readonly DateTimeOffset Now = new(2027, 1, 1, 12, 0, 0, TimeSpan.Zero);
    private static readonly EndpointApplicabilityProfile Endpoint =
        new("Windows 11", "Enterprise", "x64", "26100");
    private static readonly string Hash = new('A', 64);
    private static readonly ValidatedPackageApplicabilityEvidence Evidence = new(
        Hash, "KB5070001", "Windows 11", "Enterprise", "x64",
        22000, 27999, "https://updates.example.test/evidence/KB5070001", Now.AddHours(-1));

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
        var result = Evaluate(omitEvidence: true);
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
        var result = Evaluate(packageSha256: new string('B', 64));
        Assert.Equal("PackageEvidenceMismatch", result.Code);
    }

    [Fact]
    public void Evidence_for_another_update_is_not_applicable()
    {
        var result = Evaluate(updateIdentity: "KB5070002");
        Assert.Equal("UpdateIdentityMismatch", result.Code);
    }

    [Fact]
    public void Stale_evidence_is_blocked()
    {
        var stale = Evidence with { RetrievedUtc = Now.AddDays(-2) };
        var result = Evaluate(evidence: stale);
        Assert.Equal("ApplicabilityEvidenceStale", result.Code);
    }

    [Fact]
    public void Non_https_provenance_is_blocked()
    {
        var invalid = Evidence with { SourceReference = "file:///tmp/evidence.json" };
        var result = Evaluate(evidence: invalid);
        Assert.Equal("ApplicabilityEvidenceInvalid", result.Code);
    }

    [Fact]
    public void Missing_architecture_is_blocked_not_guessed()
    {
        var result = Evaluate(endpoint: Endpoint with { Architecture = "" });
        Assert.Equal("EndpointProfileIncomplete", result.Code);
    }

    [Fact]
    public void Future_evidence_timestamp_is_blocked()
    {
        var future = Evidence with { RetrievedUtc = Now.AddMinutes(10) };
        var result = Evaluate(evidence: future);
        Assert.Equal("ApplicabilityEvidenceTimestampInvalid", result.Code);
    }

    private static PackageApplicabilityAssessment Evaluate(
        EndpointApplicabilityProfile? endpoint = null,
        string? packageSha256 = null,
        string? updateIdentity = null,
        ValidatedPackageApplicabilityEvidence? evidence = null,
        bool omitEvidence = false) =>
        PackageApplicabilityRules.Evaluate(
            endpoint ?? Endpoint,
            packageSha256 ?? Hash,
            updateIdentity ?? "KB5070001",
            omitEvidence ? null : evidence ?? Evidence,
            Now,
            TimeSpan.FromHours(24));
}
