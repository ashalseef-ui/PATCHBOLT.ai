using Microsoft.AspNetCore.Authorization;
using PatchBolt.Application;

namespace PatchBolt.Web;

public static class ManualJobEndpoints
{
    public static IEndpointRouteBuilder MapManualJobEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapPost("/api/jobs/manual-scan", async (
            CreateManualScanRequest request, HttpContext context,
            IDeviceReadRepository devices, IManualJobRepository jobs,
            PatchBolt.Infrastructure.MicrosoftLifecycleCatalogSyncService lifecycleCatalog,
            IAuditWriter audit, CancellationToken ct) =>
        {
            var actor = context.User.Identity?.Name ?? "Unknown";
            var targets = request.Targets;
            if (targets is null || targets.Any(target => target is null))
                return Results.BadRequest(new { error = "A scan target cannot be null and at least one target is required." });
            if (!ManualScanRequestRules.IsValidSelection(
                    targets.Select(target => new ManualScanTargetIdentity(target.Hostname, target.AdObjectGuid)).ToArray(),
                    out var selectionError))
                return Results.BadRequest(new { error = selectionError });
            if (!ManualScanRequestRules.IsSupportedScanType(request.Type))
                return Results.BadRequest(new { error = "Only manual online or offline scan jobs can be queued. Deployment and restart remain unavailable." });

            // Refresh Microsoft's lifecycle data before accepting a scan request.
            // If refresh fails, fail closed and preserve the last-known-good snapshot.
            try
            {
                await lifecycleCatalog.RefreshForScanAsync(ct);
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                await audit.WriteAsync(actor, "Manual scan blocked",
                    $"Microsoft lifecycle catalogue refresh failed; no scan job was queued. {ex.Message}",
                    CancellationToken.None, "microsoft-lifecycle-catalog");
                return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);
            }

            var inventory = await devices.GetDevicesAsync(null, ct);
            var targetIdentities = targets
                .Select(target => new ManualScanTargetIdentity(target.Hostname, target.AdObjectGuid)).ToArray();
            if (!ManualScanRequestRules.MatchesCurrentInventory(inventory, targetIdentities, out var mismatchedHostname))
                return Results.Conflict(new { error = $"Endpoint {mismatchedHostname} is not currently associated with the supplied AD identity. Refresh inventory before queuing." });

            try
            {
                var type = request.Type == "OnlineScan" ? ManualJobType.OnlineScan : ManualJobType.OfflineScan;
                var job = await jobs.CreateForCurrentInventoryAsync(type, actor,
                    targets.Select(target => (target.Hostname, target.AdObjectGuid)).ToArray(), ct);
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
                await audit.WriteAsync(actor, "Manual scan job rejected", ex.Message, CancellationToken.None, "manual-scan-request");
                return Results.BadRequest(new { error = ex.Message });
            }
            catch (InvalidOperationException ex)
            {
                await audit.WriteAsync(actor, "Manual scan job conflict", ex.Message, CancellationToken.None, "manual-scan-request");
                return Results.Conflict(new { error = ex.Message });
            }
        }).RequireAuthorization(PatchBoltRoles.Operator);

        app.MapGet("/api/jobs", async (
            int? take, HttpContext context, IManualJobRepository jobs,
            IAuthorizationService authorization, CancellationToken ct) =>
        {
            if (take is < 1 or > 100)
                return Results.BadRequest(new { error = "Job history limit must be between 1 and 100." });
            var administrator = await authorization.AuthorizeAsync(context.User, null, PatchBoltRoles.Administrator);
            var actor = context.User.Identity?.Name ?? "Unknown";
            var history = await jobs.GetRecentAsync(take ?? 50, administrator.Succeeded ? null : actor, ct);
            return Results.Ok(history);
        }).RequireAuthorization(PatchBoltRoles.Operator);

        app.MapPost("/api/jobs/{id}/cancel", async (
            string id, HttpContext context, IManualJobRepository jobs,
            IAuthorizationService authorization, IAuditWriter audit, CancellationToken ct) =>
        {
            var job = await jobs.GetAsync(id, ct);
            if (job is null) return Results.NotFound();
            var administrator = await authorization.AuthorizeAsync(context.User, null, PatchBoltRoles.Administrator);
            var actor = context.User.Identity?.Name ?? "Unknown";
            if (!ManualJobAccessRules.CanAccess(job.RequestedBy, actor, administrator.Succeeded))
            {
                await audit.WriteAsync(actor, "Manual job access denied",
                    $"Stop request denied for job {job.Id}; requester ownership mismatch.", ct, $"job:{job.Id}");
                return Results.Forbid();
            }

            if (job.State == ManualJobState.StopRequested)
            {
                return Results.Accepted($"/api/jobs/{job.Id}", new
                {
                    job.Id,
                    state = ManualJobState.StopRequested.ToString(),
                    outcome = "A stop request is already pending. The job remains non-terminal until a worker confirms that stopping completed safely."
                });
            }

            var next = job.State switch
            {
                ManualJobState.Queued => ManualJobState.Cancelled,
                ManualJobState.Running => ManualJobState.StopRequested,
                _ => (ManualJobState?)null
            };
            if (next is null)
                return Results.Conflict(new { error = $"Job in state {job.State} cannot accept another stop request." });

            var outcome = next == ManualJobState.Cancelled
                ? "Cancelled by requester before execution."
                : "Stop requested by requester. A worker is not enabled; no endpoint was contacted.";
            if (!await jobs.TryTransitionAsync(job.Id, job.State, next.Value, actor, outcome, ct))
                return Results.Conflict(new { error = "Job state changed before the stop request was recorded. Refresh job history." });

            return Results.Ok(new { job.Id, state = next.Value.ToString(), outcome });
        }).RequireAuthorization(PatchBoltRoles.Operator);

        app.MapGet("/api/jobs/{id}", async (
            string id, HttpContext context, IManualJobRepository jobs,
            IAuthorizationService authorization, IAuditWriter audit, CancellationToken ct) =>
        {
            var job = await jobs.GetAsync(id, ct);
            if (job is null) return Results.NotFound();
            var administrator = await authorization.AuthorizeAsync(context.User, null, PatchBoltRoles.Administrator);
            var actor = context.User.Identity?.Name ?? "Unknown";
            if (!ManualJobAccessRules.CanAccess(job.RequestedBy, actor, administrator.Succeeded))
            {
                await audit.WriteAsync(actor, "Manual job access denied",
                    $"Read denied for job {job.Id}; requester ownership mismatch.", ct, $"job:{job.Id}");
                return Results.Forbid();
            }
            return Results.Ok(job);
        }).RequireAuthorization(PatchBoltRoles.Operator);

        return app;
    }
}

public sealed record CreateManualScanRequest(
    string Type,
    IReadOnlyList<ManualScanTargetRequest> Targets);

public sealed record ManualScanTargetRequest(string Hostname, string AdObjectGuid);
