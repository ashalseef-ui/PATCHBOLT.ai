using PatchBolt.Application;

namespace PatchBolt.Web;

public static class DeploymentRequestEndpoints
{
    public static IEndpointRouteBuilder MapDeploymentRequestEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/deployment-requests", async (
            DeploymentRequestInput input, HttpContext context,
            IDeploymentRequestRepository requests, CancellationToken ct) =>
        {
            var actor = context.User.Identity?.Name ?? "";
            if (!DeploymentRequestRules.TryValidate(input, actor, out var error))
                return Results.BadRequest(new { error });
            try { return Results.Created("/api/deployment-requests", await requests.CreateAsync(input, actor, ct)); }
            catch (ArgumentException exception) { return Results.BadRequest(new { error = exception.Message }); }
        }).RequireAuthorization(PatchBoltRoles.Operator);

        app.MapGet("/api/deployment-requests", async (
            int? take, IDeploymentRequestRepository requests, CancellationToken ct) =>
        {
            if (take is < 1 or > 100) return Results.BadRequest(new { error = "Take must be between 1 and 100." });
            return Results.Ok(await requests.GetRecentAsync(take ?? 50, ct));
        }).RequireAuthorization(PatchBoltRoles.Approver);

        app.MapPost("/api/deployment-requests/{id}/approve", async (
            string id, HttpContext context, IDeploymentRequestRepository requests, CancellationToken ct) =>
        {
            try
            {
                var result = await requests.ApproveAsync(id, context.User.Identity?.Name ?? "", ct);
                return result is null ? Results.NotFound() : Results.Ok(result);
            }
            catch (ArgumentException exception) { return Results.BadRequest(new { error = exception.Message }); }
            catch (InvalidOperationException exception) { return Results.Conflict(new { error = exception.Message }); }
        }).RequireAuthorization(PatchBoltRoles.Approver);

        app.MapPost("/api/deployment-requests/{id}/reject", async (
            string id, DeploymentRejectionInput input, HttpContext context,
            IDeploymentRequestRepository requests, CancellationToken ct) =>
        {
            try
            {
                var result = await requests.RejectAsync(id, context.User.Identity?.Name ?? "", input.Reason, ct);
                return result is null ? Results.NotFound() : Results.Ok(result);
            }
            catch (ArgumentException exception) { return Results.BadRequest(new { error = exception.Message }); }
            catch (InvalidOperationException exception) { return Results.Conflict(new { error = exception.Message }); }
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        return app;
    }
}

public sealed record DeploymentRejectionInput(string Reason);
