using PatchBolt.Application;

namespace PatchBolt.Web;

public static class PackageSignatureVerificationEndpoints
{
    public static IEndpointRouteBuilder MapPackageSignatureVerificationEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/packages/{id}/verify-signature", async (
            string id, HttpContext context, IPackageSignatureVerificationService verification,
            CancellationToken ct) =>
        {
            try
            {
                var result = await verification.VerifyAsync(id, context.User.Identity?.Name ?? "", ct);
                return result is null ? Results.NotFound() :
                    result.SignatureStatus == "Verified" ? Results.Ok(result) : Results.Conflict(result);
            }
            catch (ArgumentException exception) { return Results.BadRequest(new { error = exception.Message }); }
            catch (InvalidOperationException exception) { return Results.Conflict(new { error = exception.Message }); }
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        return app;
    }
}
