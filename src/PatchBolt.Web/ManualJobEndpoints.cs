using Microsoft.AspNetCore.Authorization;
using System.Text.RegularExpressions;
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
            return Results.Ok(history.Select(job => job with
            {
                Outcome = SanitizeJobMessage(job.Outcome),
                Targets = job.Targets.Select(target => target with
                {
                    ProgressMessage = SanitizeJobMessage(target.ProgressMessage),
                    Outcome = SanitizeJobMessage(target.Outcome)
                }).ToArray()
            }));
        }).RequireAuthorization(PatchBoltRoles.Operator);

        app.MapGet("/api/admin/manual-jobs", async (
            int? take, int? skip, string? type, string? state, DateOnly? from, DateOnly? to,
            string? actor, string? target, string? search,
            IManualJobRepository jobs, CancellationToken ct) =>
        {
            var limit = take ?? 100;
            var offset = skip ?? 0;
            if (limit is < 1 or > 100 || offset is < 0 or > 100000)
                return Results.BadRequest(new { error = "Job result limit must be between 1 and 100 and offset between 0 and 100,000." });
            if (from is { } start && (start.Year < 2000 || start.Year > 2099) ||
                to is { } end && (end.Year < 2000 || end.Year > 2099) ||
                from is { } fromDate && to is { } toDate && fromDate > toDate)
                return Results.BadRequest(new { error = "Enter a valid UTC date range between 2000 and 2099." });
            if (actor?.Length > 256 || target?.Length > 128 || search?.Length > 128)
                return Results.BadRequest(new { error = "A job filter exceeds its maximum length." });

            ManualJobType? jobType = null;
            if (!string.IsNullOrWhiteSpace(type))
            {
                if (!Enum.TryParse<ManualJobType>(type, true, out var parsed) || !Enum.IsDefined(parsed))
                    return Results.BadRequest(new { error = "Unknown manual job type." });
                jobType = parsed;
            }
            ManualJobState? jobState = null;
            if (!string.IsNullOrWhiteSpace(state))
            {
                if (!Enum.TryParse<ManualJobState>(state, true, out var parsed) || !Enum.IsDefined(parsed))
                    return Results.BadRequest(new { error = "Unknown manual job state." });
                jobState = parsed;
            }

            var fromUtc = from?.ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc);
            var beforeUtc = to?.AddDays(1).ToDateTime(TimeOnly.MinValue, DateTimeKind.Utc);
            try
            {
                var filter = new ManualJobAdminFilter(limit + 1, offset, jobType, jobState,
                    fromUtc is null ? null : new DateTimeOffset(fromUtc.Value),
                    beforeUtc is null ? null : new DateTimeOffset(beforeUtc.Value),
                    string.IsNullOrWhiteSpace(actor) ? null : actor.Trim(),
                    string.IsNullOrWhiteSpace(target) ? null : target.Trim(),
                    string.IsNullOrWhiteSpace(search) ? null : search.Trim());
                var results = await jobs.SearchAsync(filter, ct);
                var hasMore = results.Count > limit;
                return Results.Ok(new
                {
                    jobs = results.Take(limit).Select(ToAdministratorJob),
                    hasMore,
                    nextSkip = hasMore ? offset + limit : (int?)null
                });
            }
            catch (ArgumentException ex)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        app.MapGet("/api/admin/manual-jobs/{id}", async (
            string id, IManualJobRepository jobs, IAuditReadRepository audit, CancellationToken ct) =>
        {
            if (!Guid.TryParseExact(id, "N", out _))
                return Results.NotFound();
            var job = await jobs.GetAsync(id, ct);
            if (job is null) return Results.NotFound();
            var history = await audit.QueryAsync(
                AuditQuery.Recent(5000) with { Resource = $"manual-job:{id}" }, ct);
            return Results.Ok(ToAdministratorJob(job) with
            {
                History = history.Events.Select(entry => new AdministratorManualJobAuditEvent(
                    entry.Id, entry.OccurredUtc, entry.Actor, entry.Action,
                    SanitizeJobMessage(entry.Outcome))).ToArray()
            });
        }).RequireAuthorization(PatchBoltRoles.Administrator);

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
                    $"Stop request denied for job {job.Id}; requester ownership mismatch.", ct, $"manual-job:{job.Id}");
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
                    $"Read denied for job {job.Id}; requester ownership mismatch.", ct, $"manual-job:{job.Id}");
                return Results.Forbid();
            }
            return Results.Ok(job with
            {
                Outcome = SanitizeJobMessage(job.Outcome),
                Targets = job.Targets.Select(target => target with
                {
                    ProgressMessage = SanitizeJobMessage(target.ProgressMessage),
                    Outcome = SanitizeJobMessage(target.Outcome)
                }).ToArray()
            });
        }).RequireAuthorization(PatchBoltRoles.Operator);

        return app;
    }

    private static string SanitizeJobMessage(string? value)
    {
        if (string.IsNullOrEmpty(value)) return "";
        var safe = value.Length > 2000 ? value[..2000] : value;

        // Redact authentication headers before generic key/value pairs so an
        // Authorization: Bearer value cannot leave the bearer token behind.
        safe = Regex.Replace(safe, @"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", "$1 [REDACTED]");
        safe = Regex.Replace(safe,
            @"(?im)(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)",
            "$1[REDACTED]$2");
        safe = Regex.Replace(safe,
            @"(?i)([""']?(?:password|passwd|pwd|secret|token|access[_-]?token|refresh[_-]?token|client[_-]?secret|api[_-]?key|authorization|credential)[""']?\s*[:=]\s*)(?:""[^""]*""|'[^']*'|[^\s,;&}\]]+)",
            "$1[REDACTED]");
        safe = Regex.Replace(safe, @"(?i)(://)[^/@\s:]+:[^/@\s]+@", "$1[REDACTED]@");
        safe = Regex.Replace(safe, @"\bAKIA[0-9A-Z]{16}\b", "[REDACTED]");
        safe = Regex.Replace(safe,
            @"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
            "[REDACTED]");
        return safe;
    }

    private static AdministratorManualJob ToAdministratorJob(ManualJob job) =>
    new(
        job.Id, job.Type.ToString(), job.State.ToString(), job.RequestedBy,
        job.CreatedUtc, job.StartedUtc, job.FinishedUtc, job.CorrelationId,
        SanitizeJobMessage(job.Outcome),
        "Queue and persisted workflow state only. No remote endpoint execution evidence is generated by this application.",
        job.Targets.Select(target => new AdministratorManualJobTarget(
            target.Hostname, target.State.ToString(), target.CreatedUtc, target.StartedUtc,
            target.FinishedUtc, target.ProgressPercent, SanitizeJobMessage(target.ProgressMessage),
            SanitizeJobMessage(target.Outcome))).ToArray());
}

public sealed record AdministratorManualJob(
    string Id, string Type, string State, string RequestedBy,
    DateTimeOffset CreatedUtc, DateTimeOffset? StartedUtc, DateTimeOffset? FinishedUtc,
    string CorrelationId, string Outcome, string EvidenceStatus,
    IReadOnlyList<AdministratorManualJobTarget> Targets)
{
    public IReadOnlyList<AdministratorManualJobAuditEvent> History { get; init; } = [];
}

public sealed record AdministratorManualJobAuditEvent(
    long Id, DateTimeOffset OccurredUtc, string Actor, string Action, string Outcome);

public sealed record AdministratorManualJobTarget(
    string Hostname, string State, DateTimeOffset CreatedUtc,
    DateTimeOffset? StartedUtc, DateTimeOffset? FinishedUtc,
    int ProgressPercent, string ProgressMessage, string Outcome);

public sealed record CreateManualScanRequest(
    string Type,
    IReadOnlyList<ManualScanTargetRequest> Targets);

public sealed record ManualScanTargetRequest(string Hostname, string AdObjectGuid);
