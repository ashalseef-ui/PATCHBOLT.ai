using PatchBolt.Application;

namespace PatchBolt.Web;

public static class PackageReconciliationEndpoints
{
    public static IEndpointRouteBuilder MapPackageReconciliationEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/packages/reconciliation", async (
            HttpContext context, IPackageRepositoryReconciler reconciler,
            IAuditWriter audit, CancellationToken ct) =>
        {
            var report = await reconciler.ReconcileAsync(ct);
            var actor = context.User.Identity?.Name ?? "Unknown";
            var detail = $"Artifacts {report.ArtifactCount}; content files {report.ContentFileCount}; " +
                $"staging files {report.StagingFileCount}; findings {report.Findings.Count}; complete {report.ScanComplete}.";
            await audit.WriteAsync(actor, "Package repository reconciliation", detail, ct, "package-repository");
            return Results.Ok(report);
        }).RequireAuthorization(PatchBoltRoles.Administrator);
        return app;
    }
}
