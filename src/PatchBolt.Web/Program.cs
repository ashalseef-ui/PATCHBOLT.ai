using Microsoft.AspNetCore.Server.IISIntegration;
using Microsoft.AspNetCore.Authorization;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using PatchBolt.Web;

var builder = WebApplication.CreateBuilder(args);

var dataDirectory = builder.Configuration["PatchBolt:DataDirectory"]
    ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PatchBolt.ai");
var databasePath = Path.Combine(dataDirectory, "patchbolt.db");

builder.Services.AddSingleton<IDeviceReadRepository>(_ => new SqliteDeviceReadRepository(databasePath));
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

app.MapGet("/api/devices", async (IDashboardService service, CancellationToken ct) =>
    Results.Ok(await service.GetDevicesAsync(ct))).RequireAuthorization(PatchBoltRoles.Viewer);

app.MapGet("/api/discovery/preview", async (
    IConfiguration configuration, IActiveDirectoryDiscovery discovery, CancellationToken ct) =>
{
    var searchBase = configuration["Discovery:SearchBase"] ?? "";
    var staleDays = configuration.GetValue("Discovery:StaleDays", 90);
    return Results.Ok(await discovery.PreviewAsync(searchBase, staleDays, ct));
}).RequireAuthorization(PatchBoltRoles.Operator);

app.Run();

public partial class Program { }
