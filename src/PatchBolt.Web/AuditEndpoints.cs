using System.Globalization;
using PatchBolt.Application;

namespace PatchBolt.Web;

public static class AuditEndpoints
{
    public const string ExportTruncatedHeader = "X-PatchBolt-Export-Truncated";
    public const string ExportRowCountHeader = "X-PatchBolt-Export-Rows";

    public static IEndpointRouteBuilder MapAuditEndpoints(this IEndpointRouteBuilder app)
    {
        // Read-only, bounded, keyset-paginated audit listing (newest first).
        app.MapGet("/api/audit", async (
            int? take, string? actor, string? action, string? resource, string? outcome, string? from, string? to, long? beforeId,
            IAuditReadRepository repository, CancellationToken ct) =>
        {
            if (!AuditQueryRules.TryCreate(take, AuditQueryRules.DefaultPageTake, AuditQueryRules.MaxPageTake,
                    actor, action, outcome, from, to, beforeId, resource, out var query, out var error))
                return Results.BadRequest(new { error });
            var page = await repository.QueryAsync(query, ct);
            return Results.Ok(new
            {
                events = page.Events,
                hasMore = page.HasMore,
                nextBeforeId = page.NextBeforeId,
                limit = query.Take
            });
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        // Exports the newest matching events for exactly the same filters as the listing.
        // The page cursor is intentionally not accepted: an export covers the whole
        // filtered set up to the bounded export limit, not only the page on screen.
        app.MapGet("/api/audit/export", async (
            int? take, string? actor, string? action, string? resource, string? outcome, string? from, string? to,
            HttpContext context, IAuditReadRepository repository, IAuditWriter audit, CancellationToken ct) =>
        {
            if (!AuditQueryRules.TryCreate(take, AuditQueryRules.DefaultExportTake, AuditQueryRules.MaxExportTake,
                    actor, action, outcome, from, to, beforeId: null, resource, out var query, out var error))
                return Results.BadRequest(new { error });

            var page = await repository.QueryAsync(query, ct);
            var actorName = context.User.Identity?.Name ?? "Unknown";
            await audit.WriteAsync(actorName, "Audit CSV export",
                $"Exported {page.Events.Count} audit event(s){(page.HasMore ? $" (truncated at limit {query.Take})" : "")} with filters: {DescribeFilters(query)}.",
                ct, resource: "audit-history");

            context.Response.Headers[ExportRowCountHeader] = page.Events.Count.ToString(CultureInfo.InvariantCulture);
            context.Response.Headers[ExportTruncatedHeader] = page.HasMore ? "true" : "false";
            var bytes = AuditCsvFormatter.Format(page.Events);
            return Results.File(bytes, "text/csv; charset=utf-8",
                $"PatchBolt-audit-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.csv");
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        return app;
    }

    // Filter values are user-controlled and may contain secrets. Record only which
    // dimensions were used; never copy submitted filter text into the audit trail.
    private static string DescribeFilters(AuditQuery query)
    {
        var parts = new List<string>();
        if (query.Actor.Length > 0) parts.Add("actor");
        if (query.Action.Length > 0) parts.Add("action");
        if (query.Resource.Length > 0) parts.Add("resource");
        if (query.Outcome.Length > 0) parts.Add("outcome");
        if (query.FromUtc is not null) parts.Add("from");
        if (query.ToUtc is not null) parts.Add("to");
        return parts.Count == 0 ? "none" : string.Join(", ", parts);
    }
}
