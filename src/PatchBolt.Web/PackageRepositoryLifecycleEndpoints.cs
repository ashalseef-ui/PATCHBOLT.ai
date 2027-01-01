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
            catch (OperationCanceledException)
            {
                await audit.WriteAsync(actor, "Package repository cleanup preview cancelled",
                    "Administrator cleanup preview was cancelled.", CancellationToken.None, "package-repository");
                throw;
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                await audit.WriteAsync(actor, "Package repository cleanup preview failed",
                    exception.GetType().Name, CancellationToken.None, "package-repository");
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
            catch (OperationCanceledException)
            {
                await audit.WriteAsync(actor, "Package repository cleanup cancelled",
                    "Administrator cleanup was cancelled; create a fresh preview before retrying.", CancellationToken.None, $"cleanup-preview:{previewId}");
                throw;
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                await audit.WriteAsync(actor, "Package repository cleanup failed",
                    exception.GetType().Name, CancellationToken.None, $"cleanup-preview:{previewId}");
                return Results.Conflict(new { error = exception.Message });
            }
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        return app;
    }
}
