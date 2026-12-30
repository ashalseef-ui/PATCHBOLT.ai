namespace PatchBolt.Application;

public enum RestartVerificationPhase
{
    AwaitingOfflineConfirmation,
    AwaitingOnlineReturn,
    AwaitingBootTimeChange,
    Verified
}

public static class RestartVerificationRules
{
    public const int RequiredConsecutiveOfflineChecks = 3;

    public static bool IsRestartPermitted(
        bool explicitlySelected,
        EndpointOperatingRole operatingRole,
        bool stopRequested) =>
        explicitlySelected &&
        operatingRole == EndpointOperatingRole.Workstation &&
        !stopRequested;

    public static int RecordConnectivityCheck(int consecutiveOfflineChecks, bool endpointOnline)
    {
        if (consecutiveOfflineChecks < 0)
            throw new ArgumentOutOfRangeException(nameof(consecutiveOfflineChecks));
        return endpointOnline ? 0 : Math.Min(consecutiveOfflineChecks + 1, RequiredConsecutiveOfflineChecks);
    }

    public static bool HasConfirmedOffline(int consecutiveOfflineChecks) =>
        consecutiveOfflineChecks >= RequiredConsecutiveOfflineChecks;

    public static bool CanAcceptOnlineReturn(
        bool offlineConfirmed,
        DateTimeOffset restartStartedUtc,
        DateTimeOffset observedUtc,
        TimeSpan startupGracePeriod)
    {
        if (startupGracePeriod < TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(startupGracePeriod));
        return offlineConfirmed && observedUtc >= restartStartedUtc + startupGracePeriod;
    }

    public static bool HasBootTimeChanged(DateTimeOffset? previousBootUtc, DateTimeOffset? currentBootUtc) =>
        previousBootUtc.HasValue && currentBootUtc.HasValue &&
        currentBootUtc.Value > previousBootUtc.Value;

    public static RestartVerificationPhase EvaluatePhase(
        int consecutiveOfflineChecks,
        bool onlineReturnObserved,
        bool bootTimeChanged)
    {
        if (!HasConfirmedOffline(consecutiveOfflineChecks))
            return RestartVerificationPhase.AwaitingOfflineConfirmation;
        if (!onlineReturnObserved)
            return RestartVerificationPhase.AwaitingOnlineReturn;
        if (!bootTimeChanged)
            return RestartVerificationPhase.AwaitingBootTimeChange;
        return RestartVerificationPhase.Verified;
    }
}
