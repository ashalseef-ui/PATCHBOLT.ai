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
                    CancellationToken.None, "microsoft-lifecycle-catalog");
                return Results.Ok(status);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                await audit.WriteAsync(actor, "Microsoft lifecycle catalog sync", "Cancelled before activation; previous active snapshot retained.", CancellationToken.None, "microsoft-lifecycle-catalog");
                return Results.StatusCode(StatusCodes.Status409Conflict);
            }
            catch (Exception ex) when (ex is HttpRequestException or InvalidDataException or IOException or TaskCanceledException)
            {
                await audit.WriteAsync(actor, "Microsoft lifecycle catalog sync failed",
                    $"Refresh failed; previous active snapshot retained. {ex.GetType().Name}: {ex.Message}",
                    CancellationToken.None, "microsoft-lifecycle-catalog");
                return Results.Problem(
                    title: "Microsoft lifecycle sync failed",
                    detail: "The refresh could not be validated and activated. The previous active snapshot, if any, remains unchanged.",
                    statusCode: StatusCodes.Status502BadGateway);
            }
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        app.MapPost("/api/lifecycle-catalog/upload", async (
            HttpContext context,
            IFormFile file,
            MicrosoftLifecycleCatalogSyncService sync,
            IAuditWriter audit,
            CancellationToken ct) =>
        {
            var actor = context.User.Identity?.Name ?? "Unknown";
            if (file is null || file.Length <= 0 || file.Length > 25 * 1024 * 1024)
                return Results.BadRequest(new { error = "Choose a non-empty Microsoft XLSX export no larger than 25 MiB." });

            try
            {
                await using var stream = file.OpenReadStream();
                var status = await sync.ImportUploadAsync(stream, file.FileName, ct);
                await audit.WriteAsync(actor, "Microsoft lifecycle catalog upload",
                    $"Validated and activated administrator upload; records={status.RecordCount}; Windows records={status.WindowsRecordCount}; SHA-256={status.Sha256}.",
                    CancellationToken.None, "microsoft-lifecycle-catalog");
                return Results.Ok(status);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                await audit.WriteAsync(actor, "Microsoft lifecycle catalog upload", "Cancelled before activation; previous active snapshot retained.", CancellationToken.None, "microsoft-lifecycle-catalog");
                return Results.StatusCode(StatusCodes.Status409Conflict);
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException or InvalidOperationException)
            {
                await audit.WriteAsync(actor, "Microsoft lifecycle catalog upload failed",
                    $"Upload rejected; previous active snapshot retained. {ex.GetType().Name}: {ex.Message}",
                    CancellationToken.None, "microsoft-lifecycle-catalog");
                return Results.Problem(
                    title: "Microsoft lifecycle upload failed",
                    detail: "The uploaded workbook could not be validated and activated. The previous active snapshot, if any, remains unchanged.",
                    statusCode: StatusCodes.Status400BadRequest);
            }
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        return app;
    }
}
