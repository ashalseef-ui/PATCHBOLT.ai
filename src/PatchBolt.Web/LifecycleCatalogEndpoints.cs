using PatchBolt.Application;
using PatchBolt.Infrastructure;

namespace PatchBolt.Web;

public static class LifecycleCatalogEndpoints
{
    public static IEndpointRouteBuilder MapLifecycleCatalogEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/lifecycle-catalog/status", async (
            MicrosoftLifecycleCatalogSyncService sync, CancellationToken ct) =>
            Results.Ok(await sync.GetStatusAsync(ct)))
            .RequireAuthorization(PatchBoltRoles.Administrator);

        app.MapPost("/api/lifecycle-catalog/sync", async (
            HttpContext context,
            MicrosoftLifecycleCatalogSyncService sync,
            IAuditWriter audit,
            CancellationToken ct) =>
        {
            var actor = context.User.Identity?.Name ?? "Unknown";
            try
            {
                var status = await sync.SyncAsync(ct);
                await audit.WriteAsync(actor, "Microsoft lifecycle catalog sync",
                    $"Succeeded; records={status.RecordCount}; Windows records={status.WindowsRecordCount}; SHA-256={status.Sha256}.",
                    CancellationToken.None);
                return Results.Ok(status);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                await audit.WriteAsync(actor, "Microsoft lifecycle catalog sync", "Cancelled before activation; previous active snapshot retained.", CancellationToken.None);
                return Results.StatusCode(StatusCodes.Status499ClientClosedRequest);
            }
            catch (Exception ex) when (ex is HttpRequestException or InvalidDataException or IOException or TaskCanceledException)
            {
                await audit.WriteAsync(actor, "Microsoft lifecycle catalog sync failed",
                    $"Refresh failed; previous active snapshot retained. {ex.GetType().Name}: {ex.Message}",
                    CancellationToken.None);
                return Results.Problem(
                    title: "Microsoft lifecycle sync failed",
                    detail: "The refresh could not be validated and activated. The previous active snapshot, if any, remains unchanged.",
                    statusCode: StatusCodes.Status502BadGateway);
            }
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        return app;
    }
}
