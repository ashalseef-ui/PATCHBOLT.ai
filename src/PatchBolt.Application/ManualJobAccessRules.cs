namespace PatchBolt.Application;

public static class ManualJobAccessRules
{
    public static bool CanAccess(string requestedBy, string actor, bool isAdministrator) =>
        isAdministrator ||
        (!string.IsNullOrWhiteSpace(requestedBy) &&
         !string.IsNullOrWhiteSpace(actor) &&
         string.Equals(requestedBy, actor, StringComparison.OrdinalIgnoreCase));
}
