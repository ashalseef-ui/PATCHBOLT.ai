namespace PatchBolt.Application;

public enum ManualJobType
{
    OnlineScan,
    OfflineScan,
    Deployment,
    Restart,
    PostRestartVerification
}

public enum ManualJobState
{
    Queued,
    Running,
    StopRequested,
    Done,
    Incomplete,
    Failed,
    Cancelled
}

public static class ManualJobStateRules
{
    public static bool CanTransition(ManualJobState current, ManualJobState next) =>
        current switch
        {
            ManualJobState.Queued => next is ManualJobState.Running or ManualJobState.Cancelled,
            ManualJobState.Running => next is ManualJobState.StopRequested or ManualJobState.Done
                or ManualJobState.Incomplete or ManualJobState.Failed,
            ManualJobState.StopRequested => next is ManualJobState.Done or ManualJobState.Incomplete
                or ManualJobState.Failed or ManualJobState.Cancelled,
            _ => false
        };

    public static bool IsTerminal(ManualJobState state) =>
        state is ManualJobState.Done or ManualJobState.Incomplete or
            ManualJobState.Failed or ManualJobState.Cancelled;
}
