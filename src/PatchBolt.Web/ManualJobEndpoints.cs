using PatchBolt.Application;

namespace PatchBolt.Web;

public static class ManualJobEndpoints
{
    public static IEndpointRouteBuilder MapManualJobEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/jobs/manual-scan", async (
            CreateManualScanRequest request, HttpContext context,
            IDeviceReadRepository devices, IManualJobRepository jobs,
            IAuditWriter audit, CancellationToken ct) =>
        {
            var actor = context.User.Identity?.Name ?? "Unknown";
            if (request.Targets is null || request.Targets.Count is < 1 or > 5000)
                return Results.BadRequest(new { error = "Select between 1 and 5,000 inventoried endpoints." });
            if (request.Type is not ("OnlineScan" or "OfflineScan"))
                return Results.BadRequest(new { error = "Only manual online or offline scan jobs can be queued. Deployment and restart remain unavailable." });

            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var target in request.Targets)
            {
                if (!ActiveDirectoryComputerRules.IsValidComputerName(target.Hostname) ||
                    !Guid.TryParse(target.AdObjectGuid, out _) || !seen.Add(target.Hostname))
                    return Results.BadRequest(new { error = "Targets must contain unique valid hostnames and AD object GUIDs." });
            }

            var inventory = await devices.GetDevicesAsync(null, ct);
            var byName = inventory.ToDictionary(device => device.Hostname, StringComparer.OrdinalIgnoreCase);
            foreach (var target in request.Targets)
            {
                if (!byName.TryGetValue(target.Hostname, out var device) ||
                    !Guid.TryParse(device.ObjectGuid, out var currentGuid) ||
                    !Guid.TryParse(target.AdObjectGuid, out var expectedGuid) ||
                    currentGuid != expectedGuid ||
                    !string.Equals(device.IdentityStatus, "AD identity matched", StringComparison.Ordinal))
                    return Results.Conflict(new { error = $"Endpoint {target.Hostname} is not currently associated with the supplied AD identity. Refresh inventory before queuing." });
            }

            try
            {
                var type = request.Type == "OnlineScan" ? ManualJobType.OnlineScan : ManualJobType.OfflineScan;
                var job = await jobs.CreateAsync(type, actor,
                    request.Targets.Select(target => (target.Hostname, target.AdObjectGuid)).ToArray(), ct);
                await audit.WriteAsync(actor, "Manual scan job queued",
                    $"Job {job.Id}; type {job.Type}; targets {job.Targets.Count}. Queue record only; no endpoint contacted.", ct);
                return Results.Accepted($"/api/jobs/{job.Id}", new
                {
                    job.Id, type = job.Type.ToString(), state = job.State.ToString(),
                    job.CorrelationId, targetCount = job.Targets.Count,
                    executionEnabled = false,
                    message = "The job is recorded for workflow preparation only. No endpoint was contacted."
                });
            }
            catch (ArgumentException ex)
            {
                await audit.WriteAsync(actor, "Manual scan job rejected", ex.Message, CancellationToken.None);
                return Results.BadRequest(new { error = ex.Message });
            }
            catch (InvalidOperationException ex)
            {
                await audit.WriteAsync(actor, "Manual scan job conflict", ex.Message, CancellationToken.None);
                return Results.Conflict(new { error = ex.Message });
            }
        }).RequireAuthorization(PatchBoltRoles.Operator);

        app.MapGet("/api/jobs/{id}", async (
            string id, HttpContext context, IManualJobRepository jobs,
            IAuthorizationService authorization, CancellationToken ct) =>
        {
            var job = await jobs.GetAsync(id, ct);
            if (job is null) return Results.NotFound();
            var administrator = await authorization.AuthorizeAsync(context.User, null, PatchBoltRoles.Administrator);
            if (!administrator.Succeeded &&
                !string.Equals(job.RequestedBy, context.User.Identity?.Name, StringComparison.OrdinalIgnoreCase))
                return Results.Forbid();
            return Results.Ok(job);
        }).RequireAuthorization(PatchBoltRoles.Operator);

        return app;
    }
}

public sealed record CreateManualScanRequest(
    string Type,
    IReadOnlyList<ManualScanTargetRequest> Targets);

public sealed record ManualScanTargetRequest(string Hostname, string AdObjectGuid);
