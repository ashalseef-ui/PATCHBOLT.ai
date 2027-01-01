namespace PatchBolt.Application;

public sealed record DeploymentRequestReviewInput(
    string Outcome,
    string Message,
    string? SuggestedAction);

public sealed record DeploymentRequestReviewRecord(
    string Id,
    string DeploymentRequestId,
    string Actor,
    string Outcome,
    string Message,
    string? SuggestedAction,
    DateTimeOffset CreatedUtc);

public static class DeploymentRequestReviewRules
{
    private static readonly HashSet<string> Outcomes = new(StringComparer.Ordinal)
    {
        "NeedsEvidence",
        "RecommendHold",
        "ConfirmBlocked",
        "RecommendReassessment"
    };

    public static bool TryValidate(
        string? requestId,
        DeploymentRequestReviewInput? input,
        string? actor,
        out string error)
    {
        error = "";
        if (!Guid.TryParseExact(requestId, "N", out _))
            return Fail("A valid deployment request ID is required.", out error);
        if (string.IsNullOrWhiteSpace(actor) || actor.Trim().Length > 256 || actor.Any(char.IsControl))
            return Fail("A valid authenticated administrator identity is required.", out error);
        if (input is null || !Outcomes.Contains(input.Outcome))
            return Fail("A supported administrator review outcome is required.", out error);
        if (string.IsNullOrWhiteSpace(input.Message) || input.Message.Trim().Length > 1000 ||
            input.Message.Any(char.IsControl))
            return Fail("A review message of 1–1000 printable characters is required.", out error);
        if (input.SuggestedAction is { } action &&
            (action.Trim().Length > 500 || action.Any(char.IsControl)))
            return Fail("A suggested action must contain no more than 500 printable characters.", out error);
        return true;
    }

    private static bool Fail(string message, out string error)
    {
        error = message;
        return false;
    }
}
