using PatchBolt.Application;
using PatchBolt.Infrastructure;

namespace PatchBolt.Web;

public static class PackageRepositoryLifecycleEndpoints
{
    public static IEndpointRouteBuilder MapPackageRepositoryLifecycleEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/packages/repository/cleanup-preview", async (
            HttpContext context, IPackageRepositoryLifecycleService lifecycle,
            IAuditWriter audit, CancellationToken ct) =>
        {
            var actor = context.User.Identity?.Name ?? string.Empty;
            try
            {
                var preview = await lifecycle.CreateCleanupPreviewAsync(actor, ct);
                return Results.Ok(preview);
            }
            catch (Exception exception) when (exception is ArgumentException or InvalidOperationException or IOException or UnauthorizedAccessException)
            {
                await audit.WriteAsync(actor, "Package repository cleanup preview failed",
                    exception.GetType().Name, CancellationToken.None);
                return Results.Conflict(new { error = exception.Message });
            }
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        app.MapPost("/api/packages/repository/cleanup/{previewId}", async (
            string previewId, HttpContext context, IPackageRepositoryLifecycleService lifecycle,
            IAuditWriter audit, CancellationToken ct) =>
        {
            var actor = context.User.Identity?.Name ?? string.Empty;
            try
            {
                var result = await lifecycle.ExecuteCleanupAsync(previewId, actor, ct);
                return Results.Ok(result);
            }
            catch (Exception exception) when (exception is ArgumentException or InvalidOperationException or IOException or UnauthorizedAccessException or InvalidDataException)
            {
                await audit.WriteAsync(actor, "Package repository cleanup failed",
                    exception.GetType().Name, CancellationToken.None);
                return Results.Conflict(new { error = exception.Message });
            }
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        return app;
    }
}
