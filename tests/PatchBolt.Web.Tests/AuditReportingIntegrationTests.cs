using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using PatchBolt.Application;
using PatchBolt.Web;
using Xunit;

namespace PatchBolt.Web.Tests;

public sealed class AuditReportingIntegrationTests
{
    [Theory]
    [InlineData("/api/audit")]
    [InlineData("/api/audit/export")]
    public async Task Audit_reporting_is_administrator_only(string path)
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var anonymous = factory.CreateClient(new() { BaseAddress = new Uri("https://localhost"), AllowAutoRedirect = false });
        using var viewer = factory.CreateViewerClient();
        using var operatorClient = factory.CreateOperatorClient();
        using var administrator = factory.CreateAdministratorClient();

        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync(path)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await viewer.GetAsync(path)).StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, (await operatorClient.GetAsync(path)).StatusCode);
        Assert.Equal(HttpStatusCode.OK, (await administrator.GetAsync(path)).StatusCode);
    }

    [Theory]
    [InlineData("/api/audit")]
    [InlineData("/api/audit/export")]
    public async Task Audit_reporting_rejects_state_changing_methods(string path)
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var administrator = factory.CreateAdministratorClient();
        foreach (var method in new[] { HttpMethod.Post, HttpMethod.Put, HttpMethod.Delete })
        {
            using var request = new HttpRequestMessage(method, path);
            using var response = await administrator.SendAsync(request);
            Assert.True(response.StatusCode is HttpStatusCode.MethodNotAllowed or HttpStatusCode.BadRequest,
                $"{method} {path} returned {response.StatusCode}");
        }
    }

    [Theory]
    [InlineData("/api/audit?take=0")]
    [InlineData("/api/audit?take=201")]
    [InlineData("/api/audit?from=yesterday")]
    [InlineData("/api/audit?from=2027-01-02&to=2027-01-01")]
    [InlineData("/api/audit?beforeId=0")]
    [InlineData("/api/audit?outcome=%00")]
    [InlineData("/api/audit?resource=%00")]
    [InlineData("/api/audit/export?take=5001")]
    [InlineData("/api/audit/export?to=not-a-date")]
    public async Task Invalid_audit_filters_return_bad_request(string path)
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var administrator = factory.CreateAdministratorClient();
        using var response = await administrator.GetAsync(path);
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        using var body = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.False(string.IsNullOrWhiteSpace(body.RootElement.GetProperty("error").GetString()));
    }

    [Fact]
    public async Task Overlong_actor_filter_returns_bad_request()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var administrator = factory.CreateAdministratorClient();
        using var response = await administrator.GetAsync("/api/audit?actor=" + new string('a', 257));
        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Listing_paginates_and_export_matches_the_same_filters()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        var writer = factory.Services.GetRequiredService<IAuditWriter>();
        await writer.WriteAsync("DOMAIN\\alice", "Inventory import", "Rejected: stale selection", CancellationToken.None, "inventory:PC-01");
        await writer.WriteAsync("DOMAIN\\alice", "Inventory import", "Imported 2 computer(s)", CancellationToken.None);
        await writer.WriteAsync("DOMAIN\\bob", "Inventory import", "Rejected: conflict", CancellationToken.None);
        await writer.WriteAsync("DOMAIN\\alice", "Inventory import", "Rejected: cancelled", CancellationToken.None, "inventory:PC-01");
        await writer.WriteAsync("DOMAIN\\alice", "Manual scan blocked", "Rejected: offline", CancellationToken.None);
        using var administrator = factory.CreateAdministratorClient();
        const string filters = "actor=alice&action=import&resource=PC-01&outcome=rejected";

        using var firstResponse = await administrator.GetAsync("/api/audit?take=1&" + filters);
        Assert.Equal(HttpStatusCode.OK, firstResponse.StatusCode);
        using var first = JsonDocument.Parse(await firstResponse.Content.ReadAsStringAsync());
        Assert.True(first.RootElement.GetProperty("hasMore").GetBoolean());
        var firstEvent = Assert.Single(first.RootElement.GetProperty("events").EnumerateArray().ToArray());
        Assert.Equal("Rejected: cancelled", firstEvent.GetProperty("outcome").GetString());
        var cursor = first.RootElement.GetProperty("nextBeforeId").GetInt64();

        using var secondResponse = await administrator.GetAsync($"/api/audit?take=1&beforeId={cursor}&" + filters);
        using var second = JsonDocument.Parse(await secondResponse.Content.ReadAsStringAsync());
        Assert.False(second.RootElement.GetProperty("hasMore").GetBoolean());
        Assert.Equal("Rejected: stale selection",
            Assert.Single(second.RootElement.GetProperty("events").EnumerateArray().ToArray()).GetProperty("outcome").GetString());

        using var export = await administrator.GetAsync("/api/audit/export?" + filters);
        Assert.Equal(HttpStatusCode.OK, export.StatusCode);
        Assert.Equal("text/csv", export.Content.Headers.ContentType?.MediaType);
        Assert.Equal("2", export.Headers.GetValues(AuditEndpoints.ExportRowCountHeader).Single());
        Assert.Equal("false", export.Headers.GetValues(AuditEndpoints.ExportTruncatedHeader).Single());
        var lines = (await export.Content.ReadAsStringAsync())
            .Split(new[] { "\r\n", "\n" }, StringSplitOptions.RemoveEmptyEntries);
        Assert.Equal(3, lines.Length);
        Assert.Contains("Rejected: cancelled", lines[1]);
        Assert.Contains("Rejected: stale selection", lines[2]);
        Assert.Contains("inventory:PC-01", lines[1]);
        Assert.DoesNotContain(lines, line => line.Contains("DOMAIN\\bob") || line.Contains("Imported") || line.Contains("Manual scan"));
    }

    [Fact]
    public async Task Export_honours_date_range_and_limit_and_reports_truncation()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        var writer = factory.Services.GetRequiredService<IAuditWriter>();
        for (var i = 0; i < 3; i++)
            await writer.WriteAsync("DOMAIN\\alice", "Bulk", $"Event {i}", CancellationToken.None);
        using var administrator = factory.CreateAdministratorClient();

        using var limited = await administrator.GetAsync("/api/audit/export?take=2&action=Bulk");
        Assert.Equal("2", limited.Headers.GetValues(AuditEndpoints.ExportRowCountHeader).Single());
        Assert.Equal("true", limited.Headers.GetValues(AuditEndpoints.ExportTruncatedHeader).Single());

        var tomorrow = DateTimeOffset.UtcNow.UtcDateTime.Date.AddDays(1).ToString("yyyy-MM-dd");
        using var future = await administrator.GetAsync($"/api/audit/export?action=Bulk&from={tomorrow}");
        Assert.Equal("0", future.Headers.GetValues(AuditEndpoints.ExportRowCountHeader).Single());
    }

    [Fact]
    public async Task Export_is_audited_without_recording_user_supplied_filter_values()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var administrator = factory.CreateAdministratorClient();

        const string actorFilter = "SensitiveActorFilter";
        const string actionFilter = "SensitiveActionFilter";
        const string outcomeFilter = "SensitiveOutcomeFilter";
        using var export = await administrator.GetAsync(
            "/api/audit/export?actor=" + Uri.EscapeDataString(actorFilter) +
            "&action=" + Uri.EscapeDataString(actionFilter) +
            "&outcome=" + Uri.EscapeDataString(outcomeFilter) +
            "&from=2027-01-01&to=2027-01-02");
        Assert.Equal("0", export.Headers.GetValues(AuditEndpoints.ExportRowCountHeader).Single());

        var audit = factory.Services.GetRequiredService<IAuditReadRepository>();
        var events = await audit.GetRecentAsync(10, "integration-test", "Audit CSV export", CancellationToken.None);
        var recorded = Assert.Single(events);
        Assert.Contains("Exported 0 audit event(s)", recorded.Outcome);
        Assert.Contains("filters: actor, action, outcome, from, to", recorded.Outcome);
        Assert.DoesNotContain(actorFilter, recorded.Outcome, StringComparison.Ordinal);
        Assert.DoesNotContain(actionFilter, recorded.Outcome, StringComparison.Ordinal);
        Assert.DoesNotContain(outcomeFilter, recorded.Outcome, StringComparison.Ordinal);
    }
}
