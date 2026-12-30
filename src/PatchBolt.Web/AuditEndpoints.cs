using PatchBolt.Application;

namespace PatchBolt.Web;

public static class AuditEndpoints
{
    public static IEndpointRouteBuilder MapAuditEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/audit", async (
            int? take, string? actor, string? action, IAuditReadRepository repository, CancellationToken ct) =>
        {
            if ((actor?.Length ?? 0) > 256 || (action?.Length ?? 0) > 128)
                return Results.BadRequest(new { error = "Audit filters are too long." });
            return Results.Ok(await repository.GetRecentAsync(take ?? 100, actor, action, ct));
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        return app;
    }
}
