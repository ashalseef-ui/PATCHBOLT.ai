using PatchBolt.Application;

namespace PatchBolt.Web;

public static class DiscoveryEndpoints
{
    public static IEndpointRouteBuilder MapDiscoveryEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/discovery/preview", async (
            HttpContext context, IConfiguration configuration, IActiveDirectoryDiscovery discovery,
            IAuditWriter audit, CancellationToken ct) =>
        {
            var actor = context.User.Identity?.Name ?? "Unknown";
            try
            {
                var searchBase = configuration["Discovery:SearchBase"] ?? "";
                var staleDays = configuration.GetValue("Discovery:StaleDays", 90);
                var result = await discovery.PreviewAsync(searchBase, staleDays, ct);
                await audit.WriteAsync(actor, "Active Directory discovery preview",
                    $"Success: {result.TotalWindowsComputers} computers, {result.SkippedStaleOrUnsupported} skipped.", ct, "active-directory");
                return Results.Ok(result);
            }
            catch (OperationCanceledException)
            {
                await audit.WriteAsync(actor, "Active Directory discovery preview", "Cancelled", CancellationToken.None, "active-directory");
                throw;
            }
            catch (Exception ex)
            {
                await audit.WriteAsync(actor, "Active Directory discovery preview",
                    $"Failed: {ex.GetType().Name}", CancellationToken.None, "active-directory");
                throw;
            }
        }).RequireAuthorization(PatchBoltRoles.Operator);

        return app;
    }
}
