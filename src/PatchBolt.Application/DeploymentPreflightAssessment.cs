namespace PatchBolt.Application;

public enum DeploymentPreflightStatus
{
    Passed,
    Blocked,
    Warnings
}

public sealed record DeploymentPreflightFacts(
    bool EndpointIdentityVerified,
    bool PackageIntegrityVerified,
    bool PublisherSignatureVerified,
    bool TrustedApplicabilityVerified,
    bool EndpointIsWorkstation,
    bool OperatingSystemSupported,
    bool LifecycleSupported,
    bool ScanFresh,
    bool PendingReboot,
    bool ServicingBusy,
    bool OnBattery,
    bool DiskCapacitySufficient,
    bool ActiveJobConflict,
    bool SelectedUpdatesPresent,
    bool PilotRequired,
    bool PilotPassed,
    IReadOnlyList<string>? Warnings = null);

public sealed record DeploymentPreflightCheck(string Code, string Message, bool Passed);

public sealed record DeploymentPreflightAssessment(
    DeploymentPreflightStatus Status,
    IReadOnlyList<DeploymentPreflightCheck> Checks)
{
    public IReadOnlyList<DeploymentPreflightCheck> Blockers => Checks.Where(x => !x.Passed).ToArray();
    public IReadOnlyList<DeploymentPreflightCheck> Warnings => Checks.Where(x => x.Code.StartsWith("Warning:", StringComparison.Ordinal)).ToArray();
}

/// <summary>
/// Pure fail-closed policy evaluation. It consumes evidence; it does not probe,
/// contact endpoints, execute installers, schedule work, or authorize execution.
/// </summary>
public static class DeploymentPreflightRules
{
    public static DeploymentPreflightAssessment Evaluate(DeploymentPreflightFacts facts)
    {
        ArgumentNullException.ThrowIfNull(facts);
        var checks = new List<DeploymentPreflightCheck>();
        Add(facts.EndpointIdentityVerified, "EndpointIdentityUnverified", "Independent current endpoint identity verification is required.");
        Add(facts.PackageIntegrityVerified, "PackageIntegrityUnverified", "The exact stored package bytes must pass a fresh SHA-256 and size check.");
        Add(facts.PublisherSignatureVerified, "PublisherSignatureUnverified", "The package must pass the trusted publisher signature policy.");
        Add(facts.TrustedApplicabilityVerified, "PackageApplicabilityUnverified", "Trusted OS, edition, architecture and build applicability evidence is required.");
        Add(facts.EndpointIsWorkstation, "ProtectedEndpointRole", "Only explicitly classified workstations are eligible by default.");
        Add(facts.OperatingSystemSupported, "ProtectedEndpointOsType", "The endpoint OS must be a supported workstation OS, not a server or multi-session system.");
        Add(facts.LifecycleSupported, "EndpointLifecycleUnsupported", "The endpoint must have a current supported lifecycle assessment.");
        Add(facts.ScanFresh, "EndpointScanStale", "A recent successful endpoint scan bound to the current identity is required.");
        Add(!facts.PendingReboot, "PendingReboot", "A pending restart blocks deployment preparation.");
        Add(!facts.ServicingBusy, "ServicingBusy", "Active Windows servicing blocks deployment preparation.");
        Add(!facts.OnBattery, "OnBattery", "The endpoint must be connected to AC power.");
        Add(facts.DiskCapacitySufficient, "InsufficientDiskSpace", "A current disk-capacity check must confirm sufficient free space.");
        Add(!facts.ActiveJobConflict, "ActiveJobConflict", "Another active job already owns this endpoint.");
        Add(facts.SelectedUpdatesPresent, "SelectedUpdateEvidenceMissing", "Every selected update must be present in the successful scan evidence.");
        if (facts.PilotRequired)
            Add(facts.PilotPassed, "PilotGateNotPassed", "The required pilot must have a persisted successful outcome before fleet approval.");

        if (facts.Warnings is not null)
            foreach (var warning in facts.Warnings.Where(x => !string.IsNullOrWhiteSpace(x)))
                checks.Add(new DeploymentPreflightCheck("Warning:Evidence", warning.Trim(), true));

        var blockers = checks.Any(x => !x.Passed);
        var warnings = checks.Any(x => x.Code.StartsWith("Warning:", StringComparison.Ordinal));
        return new DeploymentPreflightAssessment(
            blockers ? DeploymentPreflightStatus.Blocked :
                warnings ? DeploymentPreflightStatus.Warnings : DeploymentPreflightStatus.Passed,
            checks);

        void Add(bool passed, string code, string message) =>
            checks.Add(new DeploymentPreflightCheck(code, message, passed));
    }
}
