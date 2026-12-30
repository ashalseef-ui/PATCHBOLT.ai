namespace PatchBolt.Application;

public enum PatchInstallOutcome
{
    Planned,
    Installed,
    InstallFailed,
    Skipped,
    Verified,
    StillMissing,
    Unconfirmed
}

public enum PatchVerificationState
{
    Verified,
    Missing,
    Unknown
}

public static class PatchOutcomeRules
{
    public static string Describe(
        PatchInstallOutcome install,
        PatchVerificationState verification,
        string? detail)
    {
        var explanation = string.IsNullOrWhiteSpace(detail) ? "no additional detail" : detail.Trim();
        return (verification, install) switch
        {
            (PatchVerificationState.Verified, PatchInstallOutcome.Installed) => "Installed and verified",
            (PatchVerificationState.Verified, _) => $"No longer reported missing (this run: {explanation})",
            (PatchVerificationState.Missing, PatchInstallOutcome.Installed) => "STILL MISSING although the installer reported success",
            (PatchVerificationState.Missing, PatchInstallOutcome.InstallFailed) => $"FAILED, still missing: {explanation}",
            (PatchVerificationState.Missing, _) => $"NOT INSTALLED, still missing: {explanation}",
            (_, PatchInstallOutcome.Installed) => "Installed, not yet verified",
            (_, PatchInstallOutcome.InstallFailed) => $"FAILED, not yet verified: {explanation}",
            _ => $"NOT CONFIRMED: {explanation}"
        };
    }

    public static ManualJobState AggregateJobState(IEnumerable<PatchInstallOutcome> outcomes)
    {
        ArgumentNullException.ThrowIfNull(outcomes);
        var states = outcomes.ToArray();
        if (states.Any(outcome => outcome == PatchInstallOutcome.InstallFailed))
            return ManualJobState.Failed;
        if (states.Any(outcome => outcome is PatchInstallOutcome.Planned or PatchInstallOutcome.Skipped or
            PatchInstallOutcome.StillMissing or PatchInstallOutcome.Unconfirmed))
            return ManualJobState.Incomplete;
        return ManualJobState.Done;
    }

    // A skipped/unreachable endpoint is incomplete, not an install failure.
    public static bool CountsTowardFailureBrake(PatchInstallOutcome outcome) =>
        outcome == PatchInstallOutcome.InstallFailed;
}

public sealed class FailureBrake
{
    private int _failures;

    public FailureBrake(int limit)
    {
        if (limit < 1)
            throw new ArgumentOutOfRangeException(nameof(limit), "Failure limit must be at least one.");
        Limit = limit;
    }

    public int Limit { get; }
    public int FailureCount => Volatile.Read(ref _failures);
    public bool IsTripped => FailureCount >= Limit;

    // Returns true only for the failure that first reaches the limit.
    public bool RecordFailure() => Interlocked.Increment(ref _failures) == Limit;
}
