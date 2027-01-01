using PatchBolt.Application;

namespace PatchBolt.Web;

public static class PublisherAllowlistEndpoints
{
    public static IEndpointRouteBuilder MapPublisherAllowlistEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/publisher-allowlist", async (
            IPublisherAllowlistRepository repository, CancellationToken ct) =>
            Results.Ok(await repository.GetAllAsync(ct)))
            .RequireAuthorization(PatchBoltRoles.Administrator);

        app.MapPost("/api/publisher-allowlist", async (
            PublisherAllowlistRequest? request, HttpContext context,
            IPublisherAllowlistRepository repository, CancellationToken ct) =>
        {
            var actor = GetActor(context);
            if (actor is null) return Results.Forbid();
            if (request is null) return Results.BadRequest(new { error = "Publisher entry is required." });
            try
            {
                var entry = await repository.AddAsync(request.Thumbprint ?? string.Empty,
                    request.AllowedExtensions ?? [], actor, ct);
                return Results.Created($"/api/publisher-allowlist/{entry.Id}", entry);
            }
            catch (ArgumentException exception)
            {
                return Results.BadRequest(new { error = exception.Message });
            }
            catch (InvalidOperationException exception)
            {
                return Results.Conflict(new { error = exception.Message });
            }
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        app.MapPut("/api/publisher-allowlist/{id}", async (
            string id, PublisherAllowlistRequest? request, HttpContext context,
            IPublisherAllowlistRepository repository, CancellationToken ct) =>
        {
            var actor = GetActor(context);
            if (actor is null) return Results.Forbid();
            if (request is null) return Results.BadRequest(new { error = "Publisher entry is required." });
            try
            {
                var entry = await repository.UpdateAsync(id, request.Thumbprint ?? string.Empty,
                    request.AllowedExtensions ?? [], actor, ct);
                return entry is null ? Results.NotFound() : Results.Ok(entry);
            }
            catch (ArgumentException exception)
            {
                return Results.BadRequest(new { error = exception.Message });
            }
            catch (InvalidOperationException exception)
            {
                return Results.Conflict(new { error = exception.Message });
            }
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        app.MapPost("/api/publisher-allowlist/{id}/revoke", async (
            string id, HttpContext context, IPublisherAllowlistRepository repository, CancellationToken ct) =>
        {
            var actor = GetActor(context);
            if (actor is null) return Results.Forbid();
            var entry = await repository.RevokeAsync(id, actor, ct);
            return entry is null ? Results.NotFound() : Results.Ok(entry);
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        return app;
    }

    private static string? GetActor(HttpContext context)
    {
        var actor = context.User.Identity?.Name;
        return string.IsNullOrWhiteSpace(actor) ? null : actor.Trim();
    }

    public sealed record PublisherAllowlistRequest(string? Thumbprint, string[]? AllowedExtensions);
}
