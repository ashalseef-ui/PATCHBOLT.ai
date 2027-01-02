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
builder.Services.AddSingleton<IEndpointScanResultReadRepository>(_ => new SqliteEndpointScanResultReadRepository(databasePath));
builder.Services.AddSingleton<IInventoryRepository>(inventoryRepository);
builder.Services.AddSingleton<IEndpointIdentityBaselineRepository>(_ => new SqliteEndpointIdentityBaselineRepository(databasePath));
builder.Services.AddSingleton<IAuditReadRepository>(_ => new SqliteAuditReadRepository(databasePath));
builder.Services.AddSingleton<IDeviceIdentityHistoryReadRepository>(_ => new SqliteDeviceIdentityHistoryReadRepository(databasePath));
builder.Services.AddSingleton<ISavedInventoryViewRepository>(_ => new SqliteSavedInventoryViewRepository(databasePath));
builder.Services.AddSingleton<IManualJobRepository>(_ => new SqliteManualJobRepository(databasePath));
builder.Services.AddHttpClient();
builder.Services.AddHttpClient("PatchBoltApplicabilityEvidence", client =>
    client.Timeout = TimeSpan.FromSeconds(30))
    .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler { AllowAutoRedirect = false });
builder.Services.AddSingleton(_ => new SqliteLifecycleCatalogStore(databasePath));
builder.Services.AddSingleton<ILifecycleCatalogReader>(sp => sp.GetRequiredService<SqliteLifecycleCatalogStore>());
builder.Services.AddSingleton<MicrosoftLifecycleCatalogSyncService>();
var packageDirectory = builder.Configuration["PatchBolt:PackageDirectory"]
    ?? Path.Combine(dataDirectory, "packages");
builder.Services.AddSingleton<IPackageArtifactRepository>(_ =>
    new SqlitePackageArtifactRepository(databasePath, packageDirectory));
builder.Services.AddSingleton<IPackageSignatureVerifier, WindowsAuthenticodePackageSignatureVerifier>();
builder.Services.AddSingleton<IPublisherAllowlistRepository>(_ => new SqlitePublisherAllowlistRepository(databasePath));
builder.Services.AddSingleton<IPackageSignerEvidenceIntegrityProtector>(_ =>
    new EnvironmentPackageSignerEvidenceIntegrityProtector(
        builder.Configuration["PatchBolt:SignerEvidenceHmacKeys"] ??
            Environment.GetEnvironmentVariable("PATCHBOLT_PACKAGE_SIGNER_EVIDENCE_HMAC_KEYS"),
        builder.Configuration["PatchBolt:SignerEvidenceHmacActiveKeyId"] ??
            Environment.GetEnvironmentVariable("PATCHBOLT_PACKAGE_SIGNER_EVIDENCE_HMAC_ACTIVE_KEY_ID")));
builder.Services.AddSingleton<IPackageSignatureVerificationService>(sp =>
    new SqlitePackageSignatureVerificationService(databasePath, packageDirectory,
        sp.GetRequiredService<IPackageArtifactRepository>(),
        sp.GetRequiredService<IPackageSignatureVerifier>(),
        sp.GetRequiredService<IPublisherAllowlistRepository>(),
        sp.GetRequiredService<IPackageSignerEvidenceIntegrityProtector>()));
builder.Services.AddSingleton<IPackageRepositoryReconciler>(_ =>
    new SqlitePackageRepositoryReconciler(databasePath, packageDirectory));
builder.Services.AddSingleton<IPackageSignerEvidenceValidator>(sp =>
    new SqlitePackageSignerEvidenceValidator(databasePath, packageDirectory,
        sp.GetRequiredService<IPackageArtifactRepository>(),
        sp.GetRequiredService<IPackageSignatureVerifier>(),
        sp.GetRequiredService<IPublisherAllowlistRepository>(),
        sp.GetRequiredService<IPackageSignerEvidenceIntegrityProtector>()));
var applicabilityEndpoint = builder.Configuration["PatchBolt:Applicability:EvidenceEndpoint"];
var applicabilitySourcePrefix = builder.Configuration["PatchBolt:Applicability:SourceUriPrefix"];
var applicabilitySourceId = builder.Configuration["PatchBolt:Applicability:SourceId"];
var applicabilityKeyId = builder.Configuration["PatchBolt:Applicability:KeyId"];
var applicabilityPublicKey = builder.Configuration["PatchBolt:Applicability:PublicKeySpkiBase64"];
var applicabilityIntegrityKeys = builder.Configuration["PatchBolt:Applicability:IntegrityKeys"];
var applicabilityIntegrityActiveKeyId = builder.Configuration["PatchBolt:Applicability:IntegrityActiveKeyId"];
var applicabilityLegacyIntegrityKey = builder.Configuration["PatchBolt:Applicability:IntegrityKeyBase64"];
var hasIntegrityKeyRingSettings =
    !string.IsNullOrWhiteSpace(applicabilityIntegrityKeys) ||
    !string.IsNullOrWhiteSpace(applicabilityIntegrityActiveKeyId);
var applicabilityIntegrityConfigured = hasIntegrityKeyRingSettings
    ? !string.IsNullOrWhiteSpace(applicabilityIntegrityKeys) &&
      !string.IsNullOrWhiteSpace(applicabilityIntegrityActiveKeyId)
    : !string.IsNullOrWhiteSpace(applicabilityLegacyIntegrityKey);
// Explicit, default-off production gates: possession of a URL/key alone must not
// activate applicability. The verification flag is an operator attestation, not
// proof; the source owner and key fingerprint still require independent validation.
var applicabilityExplicitlyEnabled =
    bool.TryParse(builder.Configuration["PatchBolt:Applicability:Enabled"], out var enabled) && enabled;
var applicabilityTrustIndependentlyVerified =
    bool.TryParse(builder.Configuration["PatchBolt:Applicability:TrustConfigurationVerified"], out var verified) && verified;
var applicabilityConfigured = applicabilityExplicitlyEnabled &&
    applicabilityTrustIndependentlyVerified &&
    !string.IsNullOrWhiteSpace(applicabilityEndpoint) &&
    !string.IsNullOrWhiteSpace(applicabilitySourcePrefix) &&
    !string.IsNullOrWhiteSpace(applicabilitySourceId) &&
    !string.IsNullOrWhiteSpace(applicabilityKeyId) &&
    !string.IsNullOrWhiteSpace(applicabilityPublicKey) &&
    applicabilityIntegrityConfigured;

if (applicabilityExplicitlyEnabled && !applicabilityConfigured)
    throw new InvalidOperationException("PatchBolt applicability was explicitly enabled without complete independently verified source and integrity-key configuration.");

if (applicabilityConfigured)
{
    var trust = new PackageApplicabilitySourceTrust(
        applicabilitySourceId!, applicabilitySourcePrefix!, applicabilityKeyId!, applicabilityPublicKey!);
    IPackageApplicabilityEvidenceIntegrityProtector integrityProtector;
    if (hasIntegrityKeyRingSettings)
    {
        integrityProtector = new EnvironmentPackageApplicabilityEvidenceIntegrityProtector(
            applicabilityIntegrityKeys, applicabilityIntegrityActiveKeyId);
    }
    else
    {
        byte[] legacyIntegrityKey;
        try { legacyIntegrityKey = Convert.FromBase64String(applicabilityLegacyIntegrityKey!); }
        catch (FormatException exception)
        {
            throw new InvalidOperationException("PatchBolt applicability evidence integrity key is not valid Base64.", exception);
        }
        if (legacyIntegrityKey.Length != 32)
            throw new InvalidOperationException("PatchBolt applicability evidence integrity key must be exactly 256 bits.");
        integrityProtector = new EnvironmentPackageApplicabilityEvidenceIntegrityProtector(
            "legacy=" + Convert.ToBase64String(legacyIntegrityKey), "legacy");
    }
    if (!integrityProtector.IsReady)
        throw new InvalidOperationException("PatchBolt applicability evidence HMAC key ring is not ready.");
    builder.Services.AddSingleton(trust);
    builder.Services.AddSingleton<IPackageApplicabilityEvidenceProvider>(sp =>
        new SignedJsonPackageApplicabilityEvidenceProvider(
            sp.GetRequiredService<IHttpClientFactory>().CreateClient("PatchBoltApplicabilityEvidence"),
            applicabilityEndpoint!, applicabilitySourcePrefix!));
    builder.Services.AddSingleton<IPackageApplicabilityEvidenceIntegrityProtector>(integrityProtector);
    builder.Services.AddSingleton<IPackageApplicabilityEvidenceStore>(_ =>
        new SqlitePackageApplicabilityEvidenceStore(databasePath, integrityProtector));
    builder.Services.AddSingleton<IPackageApplicabilityAssessmentService>(sp =>
        new PackageApplicabilityAssessmentService(
            sp.GetRequiredService<IPackageApplicabilityEvidenceProvider>(),
            sp.GetRequiredService<IPackageApplicabilityEvidenceStore>(),
            sp.GetRequiredService<PackageApplicabilitySourceTrust>()));
}

builder.Services.AddSingleton<IDeploymentRequestRepository>(sp =>
    new SqliteDeploymentRequestRepository(databasePath,
        sp.GetService<IPackageApplicabilityAssessmentService>(),
        sp.GetRequiredService<IPackageSignerEvidenceValidator>(), packageDirectory));
builder.Services.AddSingleton(_ => new SqliteDeploymentRequestReviewRepository(databasePath));
builder.Services.AddSingleton<IPackageRepositoryLifecycleService>(sp =>
    new SqlitePackageRepositoryLifecycleService(databasePath, packageDirectory,
        sp.GetRequiredService<IPackageRepositoryReconciler>()));
builder.Services.AddSingleton(sp => new SqliteReadinessProbe(databasePath, packageDirectory,
    sp.GetRequiredService<IPackageSignerEvidenceIntegrityProtector>(),
    sp.GetService<IPackageApplicabilityEvidenceIntegrityProtector>()));
builder.Services.AddScoped<IInventoryImportService, InventoryImportService>();
builder.Services.AddSingleton<IAuditWriter>(_ => new SqliteAuditWriter(databasePath));
builder.Services.AddScoped<IDashboardService, DashboardService>();
builder.Services.AddSingleton<IActiveDirectoryDiscovery, ActiveDirectoryDiscovery>();
builder.Services.AddSingleton<IActiveDirectoryIdentityReader, ActiveDirectoryIdentityReader>();

builder.Services.AddAntiforgery(options =>
{
    options.HeaderName = "RequestVerificationToken";
    options.Cookie.Name = "__Host-PatchBolt.Antiforgery";
    options.Cookie.Path = "/";
    options.Cookie.HttpOnly = true;
    options.Cookie.SameSite = SameSiteMode.Strict;
    options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
});

builder.Services.AddAuthentication(IISDefaults.AuthenticationScheme);
builder.Services.AddPatchBoltAuthorization();
builder.Services.AddSingleton<IAuthorizationMiddlewareResultHandler, AuditingAuthorizationResultHandler>();

var app = builder.Build();
if (!app.Environment.IsDevelopment())
    app.UseHsts();
app.UseHttpsRedirection();

// Apply browser-side protections centrally so every UI and API route receives
// the same policy. API responses contain authenticated inventory and audit data;
// prevent browsers and intermediary caches from retaining those responses.
app.Use(async (context, next) =>
{
    context.Response.OnStarting(static state =>
    {
        var httpContext = (HttpContext)state;
        var headers = httpContext.Response.Headers;
        headers["X-Content-Type-Options"] = "nosniff";
        headers["X-Frame-Options"] = "DENY";
        headers["Referrer-Policy"] = "no-referrer";
        headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()";
        headers["Content-Security-Policy"] =
            "default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'";
        if (httpContext.Request.Path.StartsWithSegments("/api"))
            headers["Cache-Control"] = "no-store";
        return Task.CompletedTask;
    }, context);

    await next(context);
});

app.UseAuthentication();
app.UseAuthorization();

// Protect every state-changing API request, including raw package uploads and
// bodyless cancellation requests. The request token is issued only to the
// authenticated same-origin application and must be echoed in the configured header.
app.Use(async (context, next) =>
{
    var method = context.Request.Method;
    var isSafeMethod = HttpMethods.IsGet(method) || HttpMethods.IsHead(method) ||
        HttpMethods.IsOptions(method) || HttpMethods.IsTrace(method);
    if (!context.Request.Path.StartsWithSegments("/api") || isSafeMethod)
    {
        await next(context);
        return;
    }

    var antiforgery = context.RequestServices.GetRequiredService<Microsoft.AspNetCore.Antiforgery.IAntiforgery>();
    if (!await antiforgery.IsRequestValidAsync(context))
    {
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        await context.Response.WriteAsJsonAsync(new { error = "A valid same-origin antiforgery token is required." });
        return;
    }

    await next(context);
});

var webRoot = app.Environment.WebRootPath ?? Path.Combine(app.Environment.ContentRootPath, "wwwroot");
app.MapGet("/", () => Results.File(Path.Combine(webRoot, "index.html"), "text/html; charset=utf-8")).RequireAuthorization();
app.MapGet("/styles.css", () => Results.File(Path.Combine(webRoot, "styles.css"), "text/css; charset=utf-8")).RequireAuthorization();
app.MapGet("/app.js", () => Results.File(Path.Combine(webRoot, "app.js"), "text/javascript; charset=utf-8")).RequireAuthorization();

app.MapGet("/health", () => Results.Ok(new { status = "ok", application = "PatchBolt.ai" })).AllowAnonymous();
app.MapGet("/health/ready", async (SqliteReadinessProbe probe, CancellationToken ct) =>
    await probe.IsReadyAsync(ct)
        ? Results.Ok(new { status = "ready", application = "PatchBolt.ai" })
        : Results.StatusCode(StatusCodes.Status503ServiceUnavailable)).AllowAnonymous();

app.MapGet("/api/antiforgery/token", (HttpContext context, Microsoft.AspNetCore.Antiforgery.IAntiforgery antiforgery) =>
{
    var tokens = antiforgery.GetAndStoreTokens(context);
    return Results.Ok(new { requestToken = tokens.RequestToken });
}).RequireAuthorization();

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
app.MapPackageSignatureVerificationEndpoints();
app.MapPublisherAllowlistEndpoints();
app.MapPackageReconciliationEndpoints();
app.MapPackageRepositoryLifecycleEndpoints();
app.MapDeploymentRequestEndpoints();
app.MapDeploymentRequestReviewEndpoints();
app.MapLifecycleCatalogEndpoints();

app.Run();

public partial class Program { }
