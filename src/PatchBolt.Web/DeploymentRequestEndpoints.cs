using Microsoft.AspNetCore.Authorization;
using PatchBolt.Application;

namespace PatchBolt.Web;

public static class DeploymentRequestEndpoints
{
    public static IEndpointRouteBuilder MapDeploymentRequestEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/deployment-requests", async (
            DeploymentRequestInput input, HttpContext context,
            IDeploymentRequestRepository requests, IAuditWriter audit, CancellationToken ct) =>
        {
            var actor = context.User.Identity?.Name ?? "";
            if (!DeploymentRequestRules.TryValidate(input, actor, out var error))
            {
                await audit.WriteAsync(actor, "Deployment request denied", error, CancellationToken.None, "deployment-request");
                return Results.BadRequest(new { error });
            }
            try { return Results.Created("/api/deployment-requests", await requests.CreateAsync(input, actor, ct)); }
            catch (ArgumentException exception)
            {
                await audit.WriteAsync(actor, "Deployment request denied", exception.Message, CancellationToken.None, "deployment-request");
                return Results.BadRequest(new { error = exception.Message });
            }
        }).RequireAuthorization(PatchBoltRoles.Operator);

        app.MapGet("/api/deployment-requests", async (
            int? take, HttpContext context, IAuthorizationService authorization,
            IDeploymentRequestRepository requests, CancellationToken ct) =>
        {
            if (take is < 1 or > 100) return Results.BadRequest(new { error = "Take must be between 1 and 100." });
            var approver = await authorization.AuthorizeAsync(context.User, null, PatchBoltRoles.Approver);
            var administrator = await authorization.AuthorizeAsync(context.User, null, PatchBoltRoles.Administrator);
            if (!approver.Succeeded && !administrator.Succeeded) return Results.Forbid();
            return Results.Ok(await requests.GetRecentAsync(take ?? 50, ct));
        }).RequireAuthorization();

        app.MapPost("/api/deployment-requests/{id}/approve", async (
            string id, HttpContext context, IDeploymentRequestRepository requests,
            IAuditWriter audit, CancellationToken ct) =>
        {
            try
            {
                var result = await requests.ApproveAsync(id, context.User.Identity?.Name ?? "", ct);
                return result is null ? Results.NotFound() : Results.Ok(result);
            }
            catch (ArgumentException exception)
            {
                await audit.WriteAsync(context.User.Identity?.Name ?? "Unknown",
                    "Deployment approval denied", $"Request {id}; {exception.Message}",
                    CancellationToken.None, $"deployment-request:{id}");
                return Results.BadRequest(new { error = exception.Message });
            }
            catch (InvalidOperationException exception)
            {
                await audit.WriteAsync(context.User.Identity?.Name ?? "Unknown",
                    "Deployment approval denied", $"Request {id}; {exception.Message}",
                    CancellationToken.None, $"deployment-request:{id}");
                return Results.Conflict(new { error = exception.Message });
            }
        }).RequireAuthorization(PatchBoltRoles.Approver);

        app.MapPost("/api/deployment-requests/{id}/reject", async (
            string id, DeploymentRejectionInput input, HttpContext context,
            IDeploymentRequestRepository requests, IAuditWriter audit, CancellationToken ct) =>
        {
            try
            {
                var result = await requests.RejectAsync(id, context.User.Identity?.Name ?? "", input.Reason, ct);
                return result is null ? Results.NotFound() : Results.Ok(result);
            }
            catch (ArgumentException exception)
            {
                await audit.WriteAsync(context.User.Identity?.Name ?? "Unknown",
                    "Deployment rejection denied", $"Request {id}; {exception.Message}",
                    CancellationToken.None, $"deployment-request:{id}");
                return Results.BadRequest(new { error = exception.Message });
            }
            catch (InvalidOperationException exception)
            {
                await audit.WriteAsync(context.User.Identity?.Name ?? "Unknown",
                    "Deployment rejection denied", $"Request {id}; {exception.Message}",
                    CancellationToken.None, $"deployment-request:{id}");
                return Results.Conflict(new { error = exception.Message });
            }
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        return app;
    }
}

public sealed record DeploymentRejectionInput(string Reason);
