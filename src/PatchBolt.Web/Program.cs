using Microsoft.AspNetCore.Server.IISIntegration;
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

// IIS supplies the individual Windows principal. Anonymous access must be disabled in IIS.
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

app.MapGet("/health", () => Results.Ok(new { status = "ok", application = "PatchBolt.ai" }))
    .AllowAnonymous();

app.MapGet("/api/session", (HttpContext context) =>
{
    var identity = context.User.Identity;
    return Results.Ok(new
    {
        authenticated = identity?.IsAuthenticated ?? false,
        name = identity?.Name ?? "Unknown",
        authenticationType = identity?.AuthenticationType ?? "None"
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
    var result = await discovery.PreviewAsync(searchBase, staleDays, ct);
    return Results.Ok(result);
}).RequireAuthorization(PatchBoltRoles.Operator);

app.Run();

public partial class Program { }
