using PatchBolt.Application;

namespace PatchBolt.Web;

public static class AuditEndpoints
{
    public static IEndpointRouteBuilder MapAuditEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/audit", async (
            int? take, string? actor, string? action, IAuditReadRepository repository, CancellationToken ct) =>
        {
            if (take is < 1 or > 200)
                return Results.BadRequest(new { error = "Audit history limit must be between 1 and 200." });
            if ((actor?.Length ?? 0) > 256 || (action?.Length ?? 0) > 128)
                return Results.BadRequest(new { error = "Audit filters are too long." });
            return Results.Ok(await repository.GetRecentAsync(take ?? 100, actor, action, ct));
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        app.MapGet("/api/audit/export", async (
            int? take, string? actor, string? action,
            IAuditReadRepository repository, CancellationToken ct) =>
        {
            if (take is < 1 or > 5000)
                return Results.BadRequest(new { error = "Audit export limit must be between 1 and 5000." });
            if ((actor?.Length ?? 0) > 256 || (action?.Length ?? 0) > 128)
                return Results.BadRequest(new { error = "Audit filters are too long." });
            var events = await repository.GetRecentAsync(take ?? 1000, actor, action, ct);
            var bytes = AuditCsvFormatter.Format(events);
            return Results.File(bytes, "text/csv; charset=utf-8",
                $"PatchBolt-audit-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.csv");
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        return app;
    }
}
