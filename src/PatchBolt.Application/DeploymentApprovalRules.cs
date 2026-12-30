namespace PatchBolt.Application;

public sealed record DeploymentApprovalFacts(
    bool ExplicitTargetAndUpdateSelection,
    bool EndpointIdentityVerified,
    bool PackageIntegrityVerified,
    bool PublisherSignatureVerified,
    bool EndpointPreflightPassed,
    bool PilotRequired,
    bool PilotPassed,
    bool ApproverAuthorized,
    string Requester,
    string Approver);

public sealed record DeploymentApprovalDecision(bool Allowed, string Code, string Message);

public static class DeploymentApprovalRules
{
    public static DeploymentApprovalDecision Evaluate(DeploymentApprovalFacts facts)
    {
        ArgumentNullException.ThrowIfNull(facts);

        if (!facts.ExplicitTargetAndUpdateSelection)
            return Deny("ExplicitSelectionRequired", "Targets and updates must be explicitly selected for this manual deployment.");
        if (!facts.EndpointIdentityVerified)
            return Deny("EndpointIdentityUnverified", "Independent endpoint identity verification is required.");
        if (!facts.PackageIntegrityVerified)
            return Deny("PackageIntegrityUnverified", "The stored package hash and size must be verified before approval.");
        if (!facts.PublisherSignatureVerified)
            return Deny("PublisherSignatureUnverified", "A trusted publisher signature is required before approval.");
        if (!facts.EndpointPreflightPassed)
            return Deny("EndpointPreflightFailed", "Every selected endpoint must pass the current deployment preflight.");
        if (facts.PilotRequired && !facts.PilotPassed)
            return Deny("PilotGateNotPassed", "The required pilot deployment must pass before fleet approval.");
        if (!facts.ApproverAuthorized)
            return Deny("ApproverNotAuthorized", "An account with the Approver role must authorize the deployment.");
        if (string.IsNullOrWhiteSpace(facts.Requester) || string.IsNullOrWhiteSpace(facts.Approver))
            return Deny("ApprovalIdentityMissing", "Both requester and approver identities must be present.");
        if (string.Equals(facts.Requester.Trim(), facts.Approver.Trim(), StringComparison.OrdinalIgnoreCase))
            return Deny("SelfApprovalNotAllowed", "The requester cannot approve their own deployment.");
        return new DeploymentApprovalDecision(true, "Approved", "All required manual deployment approval gates passed.");
    }

    private static DeploymentApprovalDecision Deny(string code, string message) =>
        new(false, code, message);
}
