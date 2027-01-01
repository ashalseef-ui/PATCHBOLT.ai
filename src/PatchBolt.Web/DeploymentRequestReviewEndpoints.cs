using PatchBolt.Application;
using PatchBolt.Infrastructure;

namespace PatchBolt.Web;

public static class DeploymentRequestReviewEndpoints
{
    public static IEndpointRouteBuilder MapDeploymentRequestReviewEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/deployment-requests/{id}/reviews", async (
            string id, DeploymentRequestReviewInput input, HttpContext context,
            SqliteDeploymentRequestReviewRepository reviews, CancellationToken ct) =>
        {
            var actor = context.User.Identity?.Name ?? "";
            if (!DeploymentRequestReviewRules.TryValidate(id, input, actor, out var error))
                return Results.BadRequest(new { error });
            try
            {
                var result = await reviews.AddAsync(id, input, actor, ct);
                return Results.Created($"/api/deployment-requests/{id}/reviews", result);
            }
            catch (KeyNotFoundException exception) { return Results.NotFound(new { error = exception.Message }); }
            catch (ArgumentException exception) { return Results.BadRequest(new { error = exception.Message }); }
            catch (InvalidOperationException exception) { return Results.Conflict(new { error = exception.Message }); }
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        app.MapGet("/api/deployment-requests/{id}/reviews", async (
            string id, int? take, SqliteDeploymentRequestReviewRepository reviews, CancellationToken ct) =>
        {
            if (take is < 1 or > 100)
                return Results.BadRequest(new { error = "Take must be between 1 and 100." });
            try { return Results.Ok(await reviews.GetRecentAsync(id, take ?? 50, ct)); }
            catch (ArgumentException exception) { return Results.BadRequest(new { error = exception.Message }); }
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        return app;
    }
}
