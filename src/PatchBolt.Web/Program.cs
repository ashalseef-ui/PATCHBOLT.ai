using Microsoft.AspNetCore.Server.IISIntegration;
using PatchBolt.Application;
using PatchBolt.Infrastructure;

var builder = WebApplication.CreateBuilder(args);

var dataDirectory = builder.Configuration["PatchBolt:DataDirectory"]
    ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "PatchBolt.ai");
var databasePath = Path.Combine(dataDirectory, "patchbolt.db");

builder.Services.AddSingleton<IDeviceReadRepository>(_ => new SqliteDeviceReadRepository(databasePath));
builder.Services.AddScoped<IDashboardService, DashboardService>();

// Production authentication is provided by IIS Windows Authentication.
// Do not enable anonymous access to the application/API in IIS.
builder.Services.AddAuthentication(IISDefaults.AuthenticationScheme);
builder.Services.AddAuthorization(options =>
{
    options.FallbackPolicy = new Microsoft.AspNetCore.Authorization.AuthorizationPolicyBuilder()
        .RequireAuthenticatedUser().Build();
});

var app = builder.Build();
app.UseHttpsRedirection();
app.UseDefaultFiles();
app.UseStaticFiles();
app.UseAuthentication();
app.UseAuthorization();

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
    Results.Ok(await service.GetSummaryAsync(ct))).RequireAuthorization();

app.MapGet("/api/devices", async (IDashboardService service, CancellationToken ct) =>
    Results.Ok(await service.GetDevicesAsync(ct))).RequireAuthorization();

app.Run();

public partial class Program;
