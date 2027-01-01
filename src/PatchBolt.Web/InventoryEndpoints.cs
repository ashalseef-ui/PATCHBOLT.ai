using PatchBolt.Application;

namespace PatchBolt.Web;

public static class InventoryEndpoints
{
    public static IEndpointRouteBuilder MapInventoryEndpoints(this IEndpointRouteBuilder app)
    {
        app.MapGet("/api/devices", async (
            string? search, string? operatingSystem, string? subnet, string? status, string? identityStatus,
            string? scanState, string? scanAge, string? role, string? build, string? edition, string? lifecycleStatus, IDashboardService service, CancellationToken ct) =>
        {
            if ((search?.Length ?? 0) > 128 || (operatingSystem?.Length ?? 0) > 128 ||
                (subnet?.Length ?? 0) > 64 || (status?.Length ?? 0) > 64 || (identityStatus?.Length ?? 0) > 64 ||
                (scanState?.Length ?? 0) > 32 || !IsValidScanState(scanState) || (scanAge?.Length ?? 0) > 32 || !IsValidScanAge(scanAge) || (role?.Length ?? 0) > 32 || !IsValidRole(role) || (build?.Length ?? 0) > 16 || (edition?.Length ?? 0) > 64 || (lifecycleStatus?.Length ?? 0) > 40 || !IsValidLifecycleStatus(lifecycleStatus))
                return Results.BadRequest(new { error = "One or more inventory filters are invalid or too long." });
            return Results.Ok(await service.GetDevicesAsync(
                new DeviceFilter(search, operatingSystem, subnet, status, identityStatus, scanState, scanAge, role, build, edition, lifecycleStatus), ct));
        }).RequireAuthorization(PatchBoltRoles.Viewer);

        app.MapGet("/api/devices/export", async (
            string? search, string? operatingSystem, string? subnet, string? status, string? identityStatus,
            string? scanState, string? scanAge, string? role, string? build, string? edition, string? lifecycleStatus, HttpContext context, IDashboardService service, IAuditWriter audit, CancellationToken ct) =>
        {
            if ((search?.Length ?? 0) > 128 || (operatingSystem?.Length ?? 0) > 128 ||
                (subnet?.Length ?? 0) > 64 || (status?.Length ?? 0) > 64 || (identityStatus?.Length ?? 0) > 64 ||
                (scanState?.Length ?? 0) > 32 || !IsValidScanState(scanState) || (scanAge?.Length ?? 0) > 32 || !IsValidScanAge(scanAge) || (role?.Length ?? 0) > 32 || !IsValidRole(role) || (build?.Length ?? 0) > 16 || (edition?.Length ?? 0) > 64 || (lifecycleStatus?.Length ?? 0) > 40 || !IsValidLifecycleStatus(lifecycleStatus))
                return Results.BadRequest(new { error = "One or more inventory filters are invalid or too long." });
            var actor = context.User.Identity?.Name ?? "Unknown";
            var devices = await service.GetDevicesAsync(
                new DeviceFilter(search, operatingSystem, subnet, status, identityStatus, scanState, scanAge, role, build, edition, lifecycleStatus), ct);
            await audit.WriteAsync(actor, "Inventory CSV export",
                $"Exported {devices.Count} endpoint row(s) with current filters.", ct, "endpoint-inventory");
            var bytes = InventoryCsvFormatter.Format(devices);
            return Results.File(bytes, "text/csv; charset=utf-8",
                $"PatchBolt-inventory-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}.csv");
        }).RequireAuthorization(PatchBoltRoles.Viewer);

        app.MapGet("/api/devices/{hostname}/latest-scan", async (
            string hostname, IEndpointScanResultReadRepository repository, CancellationToken ct) =>
        {
            if (!ActiveDirectoryComputerRules.IsValidComputerName(hostname))
                return Results.BadRequest(new { error = "A valid hostname is required." });
            var report = await repository.GetLatestAsync(hostname, ct);
            return report is null ? Results.NotFound() : Results.Ok(report);
        }).RequireAuthorization(PatchBoltRoles.Viewer);

        app.MapGet("/api/devices/{hostname}/identity-history", async (
            string hostname, IDeviceIdentityHistoryReadRepository repository, CancellationToken ct) =>
        {
            if (string.IsNullOrWhiteSpace(hostname) || hostname.Length > 63)
                return Results.BadRequest(new { error = "A valid hostname is required." });
            return Results.Ok(await repository.GetByHostnameAsync(hostname, ct));
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        app.MapGet("/api/inventory/views", async (
            ISavedInventoryViewRepository repository, CancellationToken ct) =>
            Results.Ok(await repository.GetAllAsync(ct)))
            .RequireAuthorization(PatchBoltRoles.Administrator);

        app.MapPost("/api/inventory/views", async (
            SaveInventoryViewRequest request, HttpContext context,
            ISavedInventoryViewRepository repository, IAuditWriter audit, CancellationToken ct) =>
        {
            var actor = context.User.Identity?.Name ?? "Unknown";
            if ((request.Search?.Length ?? 0) > 128 || (request.OperatingSystem?.Length ?? 0) > 128 ||
                (request.Subnet?.Length ?? 0) > 64 || (request.Status?.Length ?? 0) > 64 ||
                (request.IdentityStatus?.Length ?? 0) > 64 || (request.ScanState?.Length ?? 0) > 32 || !IsValidScanState(request.ScanState) ||
                (request.ScanAge?.Length ?? 0) > 32 || !IsValidScanAge(request.ScanAge) || (request.Role?.Length ?? 0) > 32 || !IsValidRole(request.Role) || (request.Build?.Length ?? 0) > 16 || (request.Edition?.Length ?? 0) > 64 || (request.LifecycleStatus?.Length ?? 0) > 40 || !IsValidLifecycleStatus(request.LifecycleStatus))
                return Results.BadRequest(new { error = "One or more saved filters are too long." });
            try
            {
                var saved = await repository.CreateAsync(request.Name, actor,
                    new DeviceFilter(request.Search, request.OperatingSystem, request.Subnet,
                        request.Status, request.IdentityStatus, request.ScanState, request.ScanAge, request.Role,
                        request.Build, request.Edition, request.LifecycleStatus), ct);
                await audit.WriteAsync(actor, "Inventory view saved", $"Saved shared view '{saved.Name}'.", ct, $"inventory-view:{saved.Id}");
                return Results.Ok(saved);
            }
            catch (ArgumentException ex)
            {
                return Results.BadRequest(new { error = ex.Message });
            }
            catch (Microsoft.Data.Sqlite.SqliteException ex) when (ex.SqliteErrorCode == 19)
            {
                return Results.Conflict(new { error = "A view with this name already exists for your account." });
            }
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        app.MapDelete("/api/inventory/views/{id}", async (
            string id, HttpContext context, ISavedInventoryViewRepository repository,
            IAuditWriter audit, CancellationToken ct) =>
        {
            var actor = context.User.Identity?.Name ?? "Unknown";
            if (!Guid.TryParseExact(id, "N", out _))
                return Results.BadRequest(new { error = "Invalid saved view identifier." });
            var deleted = await repository.DeleteAsync(id, ct);
            if (!deleted) return Results.NotFound();
            await audit.WriteAsync(actor, "Inventory view deleted", $"Deleted shared view {id}.", ct, $"inventory-view:{id}");
            return Results.Ok(new { deleted = true });
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        app.MapPost("/api/inventory/retire-identity", async (
            RetireIdentityRequest request, HttpContext context, IInventoryRepository repository,
            IAuditWriter audit, CancellationToken ct) =>
        {
            var actor = context.User.Identity?.Name ?? "Unknown";
            try
            {
                var retired = await repository.RetireIdentityAsync(
                    request.Hostname, request.ExpectedObjectGuid, ct);
                if (!retired)
                {
                    await audit.WriteAsync(actor, "Endpoint identity retirement",
                        $"Conflict: expected AD identity did not match current identity for {request.Hostname}.", ct, $"endpoint:{request.Hostname}");
                    return Results.Conflict(new { error = "The current endpoint identity no longer matches the supplied AD object GUID. Refresh inventory before retrying." });
                }

                await audit.WriteAsync(actor, "Endpoint identity retired",
                    $"Hostname {request.Hostname}; previous AD identity retired; awaiting explicit re-import.", ct, $"endpoint:{request.Hostname}");
                return Results.Ok(new { retired = true, hostname = request.Hostname });
            }
            catch (ArgumentException ex)
            {
                await audit.WriteAsync(actor, "Endpoint identity retirement", $"Rejected: {ex.Message}", CancellationToken.None, $"endpoint:{request.Hostname}");
                return Results.BadRequest(new { error = ex.Message });
            }
            catch (OperationCanceledException)
            {
                await audit.WriteAsync(actor, "Endpoint identity retirement", "Cancelled", CancellationToken.None, $"endpoint:{request.Hostname}");
                throw;
            }
            catch (Exception ex)
            {
                await audit.WriteAsync(actor, "Endpoint identity retirement",
                    $"Failed: {ex.GetType().Name}", CancellationToken.None, $"endpoint:{request.Hostname}");
                throw;
            }
        }).RequireAuthorization(PatchBoltRoles.Administrator);

        app.MapPost("/api/inventory/import", async (
            ImportInventoryRequest request, HttpContext context, IConfiguration configuration,
            IActiveDirectoryDiscovery discovery, IInventoryImportService importer,
            IAuditWriter audit, CancellationToken ct) =>
        {
            var actor = context.User.Identity?.Name ?? "Unknown";
            if (request.ObjectGuids is null || request.ObjectGuids.Count is < 1 or > 5000)
                return Results.BadRequest(new { error = "Select between 1 and 5,000 directory computers." });

            try
            {
                var preview = await discovery.PreviewAsync(
                    configuration["Discovery:SearchBase"] ?? "",
                    configuration.GetValue("Discovery:StaleDays", 90), ct);
                var result = await importer.ImportSelectedAsync(preview.Computers, request.ObjectGuids, ct);
                await audit.WriteAsync(actor, "Active Directory inventory import",
                    $"Imported {result.Imported}; updated {result.Updated}; conflicts {result.Conflicts.Count}.", ct, "active-directory-inventory");
                return Results.Ok(result);
            }
            catch (ArgumentException ex)
            {
                await audit.WriteAsync(actor, "Active Directory inventory import", $"Rejected: {ex.Message}", CancellationToken.None, "active-directory-inventory");
                return Results.BadRequest(new { error = ex.Message });
            }
            catch (InvalidOperationException ex)
            {
                await audit.WriteAsync(actor, "Active Directory inventory import", $"Conflict: {ex.Message}", CancellationToken.None, "active-directory-inventory");
                return Results.Conflict(new { error = ex.Message });
            }
            catch (OperationCanceledException)
            {
                await audit.WriteAsync(actor, "Active Directory inventory import", "Cancelled", CancellationToken.None, "active-directory-inventory");
                throw;
            }
            catch (Exception ex)
            {
                await audit.WriteAsync(actor, "Active Directory inventory import",
                    $"Failed: {ex.GetType().Name}", CancellationToken.None, "active-directory-inventory");
                throw;
            }
        }).RequireAuthorization(PatchBoltRoles.Operator);

        return app;
    }

    private static bool IsValidScanState(string? value) =>
        string.IsNullOrWhiteSpace(value) ||
        value.Equals("Scanned", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("Never scanned", StringComparison.OrdinalIgnoreCase);

    private static bool IsValidRole(string? value) =>
        string.IsNullOrWhiteSpace(value) ||
        value.Equals("Workstation", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("Member server", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("Domain controller", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("Unknown", StringComparison.OrdinalIgnoreCase);

    private static bool IsValidLifecycleStatus(string? value) =>
        string.IsNullOrWhiteSpace(value) ||
        value.Equals("Supported", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("EndOfSupport", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("ExtendedSecurityUpdatesUnverified", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("SpecialLifecycleReview", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("Unknown", StringComparison.OrdinalIgnoreCase);

    private static bool IsValidScanAge(string? value) =>
        string.IsNullOrWhiteSpace(value) ||
        value.Equals("Last 24 hours", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("Last 7 days", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("Last 30 days", StringComparison.OrdinalIgnoreCase) ||
        value.Equals("Older than 30 days", StringComparison.OrdinalIgnoreCase);
}

public sealed record ImportInventoryRequest(IReadOnlyList<string> ObjectGuids);
public sealed record RetireIdentityRequest(string Hostname, string ExpectedObjectGuid);
public sealed record SaveInventoryViewRequest(string Name, string? Search, string? OperatingSystem, string? Subnet, string? Status, string? IdentityStatus, string? ScanState, string? ScanAge, string? Role, string? Build, string? Edition, string? LifecycleStatus);
