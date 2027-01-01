using PatchBolt.Application;

namespace PatchBolt.Web;

public static class AuditEndpoints
{
    public static IEndpointRouteBuilder MapAuditEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/audit", async (
            int? take, string? actor, string? action, DateOnly? fromDate, DateOnly? toDate, string? outcome,
            IAuditReadRepository repository, CancellationToken ct) =>
        {
            if (take is < 1 or > 200)
                return Results.BadRequest(new { error = "Audit history limit must be between 1 and 200." });
            if ((actor?.Length ?? 0) > 256 || (action?.Length ?? 0) > 128 || (outcome?.Length ?? 0) > 512)
                return Results.BadRequest(new { error = "Audit filters are too long." });
            if (fromDate.HasValue && toDate.HasValue && fromDate > toDate)
                return Results.BadRequest(new { error = "Audit start date must not be after the end date." });
            return Results.Ok(await repository.GetRecentAsync(take ?? 100, actor, action, ct, fromDate, toDate, outcome));
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        app.MapGet("/api/audit/export", async (
            int? take, string? actor, string? action, DateOnly? fromDate, DateOnly? toDate, string? outcome,
            IAuditReadRepository repository, CancellationToken ct) =>
        {
            if (take is < 1 or > 5000)
                return Results.BadRequest(new { error = "Audit export limit must be between 1 and 5000." });
            if ((actor?.Length ?? 0) > 256 || (action?.Length ?? 0) > 128 || (outcome?.Length ?? 0) > 512)
                return Results.BadRequest(new { error = "Audit filters are too long." });
            if (fromDate.HasValue && toDate.HasValue && fromDate > toDate)
                return Results.BadRequest(new { error = "Audit start date must not be after the end date." });
            var events = await repository.GetRecentAsync(take ?? 1000, actor, action, ct, fromDate, toDate, outcome);
            var bytes = AuditCsvFormatter.Format(events);
            return Results.File(bytes, "text/csv; charset=utf-8",
                $"PatchBolt-audit-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.csv");
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        return app;
    }
}
