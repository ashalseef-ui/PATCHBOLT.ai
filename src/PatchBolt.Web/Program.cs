using Microsoft.AspNetCore.Server.IISIntegration;
using Microsoft.AspNetCore.Authorization;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using PatchBolt.Web;

var builder = WebApplication.CreateBuilder(args);

var dataDirectory = builder.Configuration["PatchBolt:DataDirectory"]
    ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PatchBolt.ai");
var databasePath = Path.Combine(dataDirectory, "patchbolt.db");
// Initialize the inventory schema before the web host accepts requests, so concurrent
// first requests cannot race the SQLite schema migration.
var inventoryRepository = new SqliteInventoryRepository(databasePath);

builder.Services.AddSingleton<IDeviceReadRepository>(_ => new SqliteDeviceReadRepository(databasePath));
builder.Services.AddSingleton<IInventoryRepository>(inventoryRepository);
builder.Services.AddSingleton<IAuditReadRepository>(_ => new SqliteAuditReadRepository(databasePath));
builder.Services.AddSingleton<IDeviceIdentityHistoryReadRepository>(_ => new SqliteDeviceIdentityHistoryReadRepository(databasePath));
builder.Services.AddScoped<IInventoryImportService, InventoryImportService>();
builder.Services.AddSingleton<IAuditWriter>(_ => new SqliteAuditWriter(databasePath));
builder.Services.AddScoped<IDashboardService, DashboardService>();
builder.Services.AddSingleton<IActiveDirectoryDiscovery, ActiveDirectoryDiscovery>();

builder.Services.AddAuthentication(IISDefaults.AuthenticationScheme);
builder.Services.AddPatchBoltAuthorization();

var app = builder.Build();
app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();

var webRoot = app.Environment.WebRootPath ?? Path.Combine(app.Environment.ContentRootPath, "wwwroot");
app.MapGet("/", () => Results.File(Path.Combine(webRoot, "index.html"), "text/html; charset=utf-8")).RequireAuthorization();
app.MapGet("/styles.css", () => Results.File(Path.Combine(webRoot, "styles.css"), "text/css; charset=utf-8")).RequireAuthorization();
app.MapGet("/app.js", () => Results.File(Path.Combine(webRoot, "app.js"), "text/javascript; charset=utf-8")).RequireAuthorization();

app.MapGet("/health", () => Results.Ok(new { status = "ok", application = "PatchBolt.ai" })).AllowAnonymous();

app.MapGet("/api/session", async (HttpContext context, IAuthorizationService authorization) =>
{
    var viewer = await authorization.AuthorizeAsync(context.User, null, PatchBoltRoles.Viewer);
    var operatorRole = await authorization.AuthorizeAsync(context.User, null, PatchBoltRoles.Operator);
    var approver = await authorization.AuthorizeAsync(context.User, null, PatchBoltRoles.Approver);
    var administrator = await authorization.AuthorizeAsync(context.User, null, PatchBoltRoles.Administrator);
    return Results.Ok(new
    {
        authenticated = context.User.Identity?.IsAuthenticated ?? false,
        name = context.User.Identity?.Name ?? "Unknown",
        authenticationType = context.User.Identity?.AuthenticationType ?? "None",
        canView = viewer.Succeeded,
        canOperate = operatorRole.Succeeded,
        canApprove = approver.Succeeded,
        isAdministrator = administrator.Succeeded
    });
}).RequireAuthorization();

app.MapGet("/api/dashboard/summary", async (IDashboardService service, CancellationToken ct) =>
    Results.Ok(await service.GetSummaryAsync(ct))).RequireAuthorization(PatchBoltRoles.Viewer);

app.MapGet("/api/devices", async (
    string? search, string? operatingSystem, string? subnet, string? status, string? identityStatus,
    IDashboardService service, CancellationToken ct) =>
{
    if ((search?.Length ?? 0) > 128 || (operatingSystem?.Length ?? 0) > 128 ||
        (subnet?.Length ?? 0) > 64 || (status?.Length ?? 0) > 64 || (identityStatus?.Length ?? 0) > 64)
        return Results.BadRequest(new { error = "One or more inventory filters are too long." });
    return Results.Ok(await service.GetDevicesAsync(
        new DeviceFilter(search, operatingSystem, subnet, status, identityStatus), ct));
}).RequireAuthorization(PatchBoltRoles.Viewer);

app.MapGet("/api/audit", async (
    int? take, string? actor, string? action, IAuditReadRepository repository, CancellationToken ct) =>
{
    if ((actor?.Length ?? 0) > 256 || (action?.Length ?? 0) > 128)
        return Results.BadRequest(new { error = "Audit filters are too long." });
    return Results.Ok(await repository.GetRecentAsync(take ?? 100, actor, action, ct));
}).RequireAuthorization(PatchBoltRoles.Administrator);

app.MapGet("/api/devices/{hostname}/identity-history", async (
    string hostname, IDeviceIdentityHistoryReadRepository repository, CancellationToken ct) =>
{
    if (string.IsNullOrWhiteSpace(hostname) || hostname.Length > 63)
        return Results.BadRequest(new { error = "A valid hostname is required." });
    return Results.Ok(await repository.GetByHostnameAsync(hostname, ct));
}).RequireAuthorization(PatchBoltRoles.Administrator);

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
            $"Success: {result.TotalWindowsComputers} computers, {result.SkippedStaleOrUnsupported} skipped.", ct);
        return Results.Ok(result);
    }
    catch (OperationCanceledException)
    {
        await audit.WriteAsync(actor, "Active Directory discovery preview", "Cancelled", CancellationToken.None);
        throw;
    }
    catch (Exception ex)
    {
        await audit.WriteAsync(actor, "Active Directory discovery preview",
            $"Failed: {ex.GetType().Name}", CancellationToken.None);
        throw;
    }
}).RequireAuthorization(PatchBoltRoles.Operator);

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
        // Re-query AD at import time. Never trust stale browser-supplied names or attributes.
        var preview = await discovery.PreviewAsync(
            configuration["Discovery:SearchBase"] ?? "",
            configuration.GetValue("Discovery:StaleDays", 90), ct);
        var result = await importer.ImportSelectedAsync(preview.Computers, request.ObjectGuids, ct);
        await audit.WriteAsync(actor, "Active Directory inventory import",
            $"Imported {result.Imported}; updated {result.Updated}; conflicts {result.Conflicts.Count}.", ct);
        return Results.Ok(result);
    }
    catch (ArgumentException ex)
    {
        await audit.WriteAsync(actor, "Active Directory inventory import", $"Rejected: {ex.Message}", CancellationToken.None);
        return Results.BadRequest(new { error = ex.Message });
    }
    catch (InvalidOperationException ex)
    {
        await audit.WriteAsync(actor, "Active Directory inventory import", $"Conflict: {ex.Message}", CancellationToken.None);
        return Results.Conflict(new { error = ex.Message });
    }
    catch (OperationCanceledException)
    {
        await audit.WriteAsync(actor, "Active Directory inventory import", "Cancelled", CancellationToken.None);
        throw;
    }
    catch (Exception ex)
    {
        await audit.WriteAsync(actor, "Active Directory inventory import",
            $"Failed: {ex.GetType().Name}", CancellationToken.None);
        throw;
    }
}).RequireAuthorization(PatchBoltRoles.Operator);

app.Run();

public sealed record ImportInventoryRequest(IReadOnlyList<string> ObjectGuids);

public partial class Program { }
