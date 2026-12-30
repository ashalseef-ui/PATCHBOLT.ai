using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class DeploymentApprovalRulesTests
{
    private static DeploymentApprovalFacts ValidFacts() => new(
        ExplicitTargetAndUpdateSelection: true,
        EndpointIdentityVerified: true,
        PackageIntegrityVerified: true,
        PublisherSignatureVerified: true,
        EndpointPreflightPassed: true,
        PilotRequired: true,
        PilotPassed: true,
        ApproverAuthorized: true,
        Requester: "DOMAIN\\operator",
        Approver: "DOMAIN\\approver");

    [Fact]
    public void Allows_only_when_every_gate_passes_and_approver_is_independent()
    {
        var result = DeploymentApprovalRules.Evaluate(ValidFacts());
        Assert.True(result.Allowed);
        Assert.Equal("Approved", result.Code);
    }

    [Theory]
    [InlineData("ExplicitTargetAndUpdateSelection", "ExplicitSelectionRequired")]
    [InlineData("EndpointIdentityVerified", "EndpointIdentityUnverified")]
    [InlineData("PackageIntegrityVerified", "PackageIntegrityUnverified")]
    [InlineData("PublisherSignatureVerified", "PublisherSignatureUnverified")]
    [InlineData("EndpointPreflightPassed", "EndpointPreflightFailed")]
    [InlineData("PilotPassed", "PilotGateNotPassed")]
    [InlineData("ApproverAuthorized", "ApproverNotAuthorized")]
    public void Denies_when_any_required_gate_is_missing(string gate, string expectedCode)
    {
        var facts = ValidFacts();
        facts = gate switch
        {
            "ExplicitTargetAndUpdateSelection" => facts with { ExplicitTargetAndUpdateSelection = false },
            "EndpointIdentityVerified" => facts with { EndpointIdentityVerified = false },
            "PackageIntegrityVerified" => facts with { PackageIntegrityVerified = false },
            "PublisherSignatureVerified" => facts with { PublisherSignatureVerified = false },
            "EndpointPreflightPassed" => facts with { EndpointPreflightPassed = false },
            "PilotPassed" => facts with { PilotPassed = false },
            "ApproverAuthorized" => facts with { ApproverAuthorized = false },
            _ => throw new ArgumentOutOfRangeException(nameof(gate))
        };

        var result = DeploymentApprovalRules.Evaluate(facts);
        Assert.False(result.Allowed);
        Assert.Equal(expectedCode, result.Code);
    }

    [Fact]
    public void Pilot_is_not_required_when_policy_does_not_require_it()
    {
        var result = DeploymentApprovalRules.Evaluate(ValidFacts() with { PilotRequired = false, PilotPassed = false });
        Assert.True(result.Allowed);
    }

    [Theory]
    [InlineData("DOMAIN\\operator", "domain\\OPERATOR")]
    [InlineData("", "DOMAIN\\approver")]
    [InlineData("DOMAIN\\operator", " ")]
    public void Denies_self_approval_or_missing_approval_identities(string requester, string approver)
    {
        var result = DeploymentApprovalRules.Evaluate(ValidFacts() with
        {
            Requester = requester,
            Approver = approver
        });
        Assert.False(result.Allowed);
    }

    [Fact]
    public void Null_facts_are_rejected()
    {
        Assert.Throws<ArgumentNullException>(() => DeploymentApprovalRules.Evaluate(null!));
    }
}
