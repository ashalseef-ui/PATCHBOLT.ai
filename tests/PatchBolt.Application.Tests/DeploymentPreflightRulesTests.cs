using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class DeploymentPreflightRulesTests
{
    private static DeploymentPreflightFacts SafeFacts() => new(
        EndpointIdentityVerified: true,
        PackageIntegrityVerified: true,
        PublisherSignatureVerified: true,
        TrustedApplicabilityVerified: true,
        EndpointIsWorkstation: true,
        OperatingSystemSupported: true,
        LifecycleSupported: true,
        ScanFresh: true,
        PendingReboot: false,
        ServicingBusy: false,
        OnBattery: false,
        DiskCapacitySufficient: true,
        ActiveJobConflict: false,
        SelectedUpdatesPresent: true,
        PilotRequired: false,
        PilotPassed: false);

    [Fact]
    public void All_positive_evidence_returns_passed()
    {
        var result = DeploymentPreflightRules.Evaluate(SafeFacts());
        Assert.Equal(DeploymentPreflightStatus.Passed, result.Status);
        Assert.Empty(result.Blockers);
    }

    [Theory]
    [InlineData(nameof(DeploymentPreflightFacts.EndpointIdentityVerified), "EndpointIdentityUnverified")]
    [InlineData(nameof(DeploymentPreflightFacts.PackageIntegrityVerified), "PackageIntegrityUnverified")]
    [InlineData(nameof(DeploymentPreflightFacts.PublisherSignatureVerified), "PublisherSignatureUnverified")]
    [InlineData(nameof(DeploymentPreflightFacts.TrustedApplicabilityVerified), "PackageApplicabilityUnverified")]
    [InlineData(nameof(DeploymentPreflightFacts.EndpointIsWorkstation), "ProtectedEndpointRole")]
    [InlineData(nameof(DeploymentPreflightFacts.OperatingSystemSupported), "ProtectedEndpointOsType")]
    [InlineData(nameof(DeploymentPreflightFacts.LifecycleSupported), "EndpointLifecycleUnsupported")]
    [InlineData(nameof(DeploymentPreflightFacts.ScanFresh), "EndpointScanStale")]
    [InlineData(nameof(DeploymentPreflightFacts.PendingReboot), "PendingReboot")]
    [InlineData(nameof(DeploymentPreflightFacts.ServicingBusy), "ServicingBusy")]
    [InlineData(nameof(DeploymentPreflightFacts.OnBattery), "OnBattery")]
    [InlineData(nameof(DeploymentPreflightFacts.DiskCapacitySufficient), "InsufficientDiskSpace")]
    [InlineData(nameof(DeploymentPreflightFacts.ActiveJobConflict), "ActiveJobConflict")]
    [InlineData(nameof(DeploymentPreflightFacts.SelectedUpdatesPresent), "SelectedUpdateEvidenceMissing")]
    public void Each_missing_or_unsafe_gate_blocks(string property, string expectedCode)
    {
        var facts = SafeFacts();
        facts = property switch
        {
            nameof(DeploymentPreflightFacts.EndpointIdentityVerified) => facts with { EndpointIdentityVerified = false },
            nameof(DeploymentPreflightFacts.PackageIntegrityVerified) => facts with { PackageIntegrityVerified = false },
            nameof(DeploymentPreflightFacts.PublisherSignatureVerified) => facts with { PublisherSignatureVerified = false },
            nameof(DeploymentPreflightFacts.TrustedApplicabilityVerified) => facts with { TrustedApplicabilityVerified = false },
            nameof(DeploymentPreflightFacts.EndpointIsWorkstation) => facts with { EndpointIsWorkstation = false },
            nameof(DeploymentPreflightFacts.OperatingSystemSupported) => facts with { OperatingSystemSupported = false },
            nameof(DeploymentPreflightFacts.LifecycleSupported) => facts with { LifecycleSupported = false },
            nameof(DeploymentPreflightFacts.ScanFresh) => facts with { ScanFresh = false },
            nameof(DeploymentPreflightFacts.PendingReboot) => facts with { PendingReboot = true },
            nameof(DeploymentPreflightFacts.ServicingBusy) => facts with { ServicingBusy = true },
            nameof(DeploymentPreflightFacts.OnBattery) => facts with { OnBattery = true },
            nameof(DeploymentPreflightFacts.DiskCapacitySufficient) => facts with { DiskCapacitySufficient = false },
            nameof(DeploymentPreflightFacts.ActiveJobConflict) => facts with { ActiveJobConflict = true },
            nameof(DeploymentPreflightFacts.SelectedUpdatesPresent) => facts with { SelectedUpdatesPresent = false },
            _ => throw new ArgumentOutOfRangeException(nameof(property))
        };

        var result = DeploymentPreflightRules.Evaluate(facts);
        Assert.Equal(DeploymentPreflightStatus.Blocked, result.Status);
        Assert.Contains(result.Blockers, x => x.Code == expectedCode);
    }

    [Fact]
    public void Required_pilot_blocks_until_success_is_persisted()
    {
        var result = DeploymentPreflightRules.Evaluate(SafeFacts() with { PilotRequired = true });
        Assert.Contains(result.Blockers, x => x.Code == "PilotGateNotPassed");
    }

    [Fact]
    public void Warnings_are_distinct_from_blockers()
    {
        var result = DeploymentPreflightRules.Evaluate(SafeFacts() with { Warnings = ["Lifecycle data is nearing refresh age."] });
        Assert.Equal(DeploymentPreflightStatus.Warnings, result.Status);
        Assert.Empty(result.Blockers);
        Assert.Single(result.Warnings);
    }
}
