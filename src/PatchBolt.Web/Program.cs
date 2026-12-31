using Microsoft.AspNetCore.Server.IISIntegration;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Authorization.Policy;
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
builder.Services.AddSingleton<IEndpointIdentityBaselineRepository>(_ => new SqliteEndpointIdentityBaselineRepository(databasePath));
builder.Services.AddSingleton<IAuditReadRepository>(_ => new SqliteAuditReadRepository(databasePath));
builder.Services.AddSingleton<IDeviceIdentityHistoryReadRepository>(_ => new SqliteDeviceIdentityHistoryReadRepository(databasePath));
builder.Services.AddSingleton<ISavedInventoryViewRepository>(_ => new SqliteSavedInventoryViewRepository(databasePath));
builder.Services.AddSingleton<IManualJobRepository>(_ => new SqliteManualJobRepository(databasePath));
var packageDirectory = builder.Configuration["PatchBolt:PackageDirectory"]
    ?? Path.Combine(dataDirectory, "packages");
builder.Services.AddSingleton<IPackageArtifactRepository>(_ =>
    new SqlitePackageArtifactRepository(databasePath, packageDirectory));
builder.Services.AddSingleton<IPackageSignatureVerifier, WindowsAuthenticodePackageSignatureVerifier>();
builder.Services.AddSingleton<IPackageRepositoryReconciler>(_ =>
    new SqlitePackageRepositoryReconciler(databasePath, packageDirectory));
builder.Services.AddSingleton(_ => new SqliteReadinessProbe(databasePath, packageDirectory));
builder.Services.AddScoped<IInventoryImportService, InventoryImportService>();
builder.Services.AddSingleton<IAuditWriter>(_ => new SqliteAuditWriter(databasePath));
builder.Services.AddScoped<IDashboardService, DashboardService>();
builder.Services.AddSingleton<IActiveDirectoryDiscovery, ActiveDirectoryDiscovery>();
builder.Services.AddSingleton<IActiveDirectoryIdentityReader, ActiveDirectoryIdentityReader>();

builder.Services.AddAuthentication(IISDefaults.AuthenticationScheme);
builder.Services.AddPatchBoltAuthorization();
builder.Services.AddSingleton<IAuthorizationMiddlewareResultHandler, AuditingAuthorizationResultHandler>();

var app = builder.Build();
app.UseHttpsRedirection();
app.UseAuthentication();
app.UseAuthorization();

var webRoot = app.Environment.WebRootPath ?? Path.Combine(app.Environment.ContentRootPath, "wwwroot");
app.MapGet("/", () => Results.File(Path.Combine(webRoot, "index.html"), "text/html; charset=utf-8")).RequireAuthorization();
app.MapGet("/styles.css", () => Results.File(Path.Combine(webRoot, "styles.css"), "text/css; charset=utf-8")).RequireAuthorization();
app.MapGet("/app.js", () => Results.File(Path.Combine(webRoot, "app.js"), "text/javascript; charset=utf-8")).RequireAuthorization();

app.MapGet("/health", () => Results.Ok(new { status = "ok", application = "PatchBolt.ai" })).AllowAnonymous();
app.MapGet("/health/ready", async (SqliteReadinessProbe probe, CancellationToken ct) =>
    await probe.IsReadyAsync(ct)
        ? Results.Ok(new { status = "ready", application = "PatchBolt.ai" })
        : Results.StatusCode(StatusCodes.Status503ServiceUnavailable)).AllowAnonymous();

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

app.MapInventoryEndpoints();
app.MapDiscoveryEndpoints();
app.MapAuditEndpoints();
app.MapManualJobEndpoints();
app.MapPackageArtifactEndpoints();
app.MapPackageReconciliationEndpoints();

app.Run();

public partial class Program { }
