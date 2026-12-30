using Microsoft.AspNetCore.Http.Features;
using PatchBolt.Application;

namespace PatchBolt.Web;

public static class PackageArtifactEndpoints
{
    // IIS requestFiltering also needs a matching maxAllowedContentLength. The
    // application cap is below the unsigned 32-bit IIS limit.
    private const long MaximumUploadBytes = 4_294_967_295;

    public static IEndpointRouteBuilder MapPackageArtifactEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/packages", async (
            int? take, IPackageArtifactRepository packages, CancellationToken ct) =>
        {
            if (take is < 1 or > 100)
                return Results.BadRequest(new { error = "Package history limit must be between 1 and 100." });
            var artifacts = await packages.GetRecentAsync(take ?? 50, ct);
            return Results.Ok(artifacts.Select(ToSummary));
        }).RequireAuthorization(PatchBoltRoles.Operator);

        app.MapGet("/api/packages/{id}", async (
            string id, IPackageArtifactRepository packages, CancellationToken ct) =>
        {
            var artifact = await packages.GetAsync(id, ct);
            return artifact is null ? Results.NotFound() : Results.Ok(ToSummary(artifact));
        }).RequireAuthorization(PatchBoltRoles.Operator);

        app.MapPost("/api/packages/{id}/verify-integrity", async (
            string id, HttpContext context, IPackageArtifactRepository packages,
            IAuditWriter audit, CancellationToken ct) =>
        {
            var actor = context.User.Identity?.Name ?? "Unknown";
            var result = await packages.VerifyIntegrityAsync(id, ct);
            if (result is null)
                return Results.NotFound();
            await audit.WriteAsync(actor, "Package integrity verification",
                $"Artifact {id}; intact {result.IsIntact}; expected {result.ExpectedSha256}; actual {result.ActualSha256 ?? "missing"}.", ct);
            return result.IsIntact
                ? Results.Ok(result)
                : Results.Conflict(result);
        }).RequireAuthorization(PatchBoltRoles.Operator);

        app.MapPost("/api/packages", async (
            HttpRequest request, string? fileName, string? sha256,
            HttpContext context, IPackageArtifactRepository packages,
            IAuditWriter audit, CancellationToken ct) =>
        {
            var actor = context.User.Identity?.Name ?? "Unknown";
            if (!PackageArtifactRules.IsSupportedFileName(fileName))
                return Results.BadRequest(new { error = "Provide a safe package filename with MSU, CAB, MSI, MSP or EXE extension." });
            if (!PackageArtifactRules.IsValidSha256(sha256))
                return Results.BadRequest(new { error = "A 64-character SHA-256 digest is required." });
            if (request.ContentLength is <= 0 or > MaximumUploadBytes)
                return Results.BadRequest(new { error = "Package upload body must be between 1 byte and 4 GiB minus 1 byte." });

            var sizeLimit = context.Features.Get<IHttpMaxRequestBodySizeFeature>();
            if (sizeLimit is null)
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            if (sizeLimit.IsReadOnly)
                return Results.Conflict(new { error = "The server request-size limit was already fixed before package upload began." });
            sizeLimit.MaxRequestBodySize = MaximumUploadBytes;

            try
            {
                var artifact = await packages.StoreAsync(request.Body, fileName!, sha256!, actor, ct);
                await audit.WriteAsync(actor, "Package artifact stored",
                    $"SHA-256 {artifact.Sha256}; bytes {artifact.SizeBytes}; signature status Pending. Not approved for deployment.", ct);
                return Results.Created($"/api/packages/{artifact.Id}", ToSummary(artifact));
            }
            catch (InvalidDataException exception)
            {
                await audit.WriteAsync(actor, "Package artifact rejected", exception.Message, CancellationToken.None);
                return Results.BadRequest(new { error = exception.Message });
            }
            catch (ArgumentException exception)
            {
                await audit.WriteAsync(actor, "Package artifact rejected", exception.Message, CancellationToken.None);
                return Results.BadRequest(new { error = exception.Message });
            }
        }).RequireAuthorization(PatchBoltRoles.Operator);

        return app;
    }

    private static object ToSummary(PackageArtifact artifact) => new
    {
        artifact.Id,
        artifact.FileName,
        artifact.Sha256,
        artifact.SizeBytes,
        artifact.PackageExtension,
        artifact.ImportedBy,
        artifact.ImportedUtc,
        artifact.SignatureStatus,
        approvedForDeployment = false
    };
}
