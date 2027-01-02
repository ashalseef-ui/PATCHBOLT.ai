using Xunit;
using System.Net;
using System.Security.Claims;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Data.Sqlite;
using PatchBolt.Application;
using PatchBolt.Web;

namespace PatchBolt.Web.Tests;

public sealed class WebSecurityIntegrationTests
{
    [Fact]
    public async Task Anonymous_user_can_check_health_but_cannot_access_session()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateClient();

        Assert.Equal(HttpStatusCode.OK, (await client.GetAsync("/health")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/session")).StatusCode);
    }

    [Fact]
    public async Task Authenticated_operator_must_supply_antiforgery_token_for_state_changes()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateOperatorClient();

        using var rejected = await client.PostAsync("/api/jobs/missing-job/cancel", content: null);
        Assert.Equal(HttpStatusCode.BadRequest, rejected.StatusCode);

        using var tokenResponse = await client.GetAsync("/api/antiforgery/token");
        tokenResponse.EnsureSuccessStatusCode();
        using var tokenJson = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        var requestToken = tokenJson.RootElement.GetProperty("requestToken").GetString();
        Assert.False(string.IsNullOrWhiteSpace(requestToken));
        Assert.True(tokenResponse.Headers.TryGetValues("Set-Cookie", out var setCookies));
        var antiforgeryCookie = Assert.Single(setCookies!, value =>
            value.StartsWith("__Host-PatchBolt.Antiforgery=", StringComparison.Ordinal));
        Assert.Contains("path=/", antiforgeryCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("secure", antiforgeryCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("httponly", antiforgeryCookie, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("samesite=strict", antiforgeryCookie, StringComparison.OrdinalIgnoreCase);

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/jobs/missing-job/cancel");
        request.Headers.Add("RequestVerificationToken", requestToken);
        using var accepted = await client.SendAsync(request);

        // 404 is the endpoint result: the request passed the antiforgery middleware.
        Assert.Equal(HttpStatusCode.NotFound, accepted.StatusCode);
    }

    [Fact]
    public async Task Manual_scan_rejects_null_target_collection_after_antiforgery_validation()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateOperatorClient();

        using var tokenResponse = await client.GetAsync("/api/antiforgery/token");
        tokenResponse.EnsureSuccessStatusCode();
        using var tokenJson = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        var requestToken = tokenJson.RootElement.GetProperty("requestToken").GetString();

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/jobs/manual-scan")
        {
            Content = System.Net.Http.Json.JsonContent.Create(new { type = "OnlineScan", targets = (object?)null })
        };
        request.Headers.Add("RequestVerificationToken", requestToken);

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Manual_scan_does_not_queue_a_job_when_lifecycle_refresh_fails()
    {
        using var factory = new PatchBoltWebApplicationFactory(failLifecycleRefresh: true);
        using var client = factory.CreateOperatorClient();

        using var tokenResponse = await client.GetAsync("/api/antiforgery/token");
        tokenResponse.EnsureSuccessStatusCode();
        using var tokenJson = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        var requestToken = tokenJson.RootElement.GetProperty("requestToken").GetString();

        using var request = new HttpRequestMessage(HttpMethod.Post, "/api/jobs/manual-scan")
        {
            Content = System.Net.Http.Json.JsonContent.Create(new
            {
                type = "OnlineScan",
                targets = new[]
                {
                    new { hostname = "PC-LIFECYCLE-FAIL", adObjectGuid = Guid.NewGuid().ToString("D") }
                }
            })
        };
        request.Headers.Add("RequestVerificationToken", requestToken);

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        var jobs = factory.Services.GetRequiredService<IManualJobRepository>();
        Assert.Empty(await jobs.GetRecentAsync(10, "integration-test", CancellationToken.None));

        var audit = factory.Services.GetRequiredService<IAuditReadRepository>();
        var events = await audit.GetRecentAsync(
            10, "integration-test", "Manual scan blocked", CancellationToken.None);
        Assert.Contains(events, entry =>
            entry.Outcome.Contains("no scan job was queued", StringComparison.OrdinalIgnoreCase));
    }

    [Theory]
    [InlineData("POST", "/api/jobs/manual-scan")]
    [InlineData("POST", "/api/jobs/missing-job/cancel")]
    [InlineData("POST", "/api/packages")]
    [InlineData("POST", "/api/packages/missing-package/verify-integrity")]
    [InlineData("POST", "/api/inventory/views")]
    [InlineData("DELETE", "/api/inventory/views/missing-view")]
    [InlineData("POST", "/api/inventory/retire-identity")]
    [InlineData("POST", "/api/inventory/import")]
    [InlineData("POST", "/api/lifecycle-catalog/sync")]
    [InlineData("POST", "/api/lifecycle-catalog/upload")]
    [InlineData("POST", "/api/publisher-allowlist")]
    [InlineData("PUT", "/api/publisher-allowlist/missing-entry")]
    [InlineData("POST", "/api/publisher-allowlist/missing-entry/revoke")]
    [InlineData("POST", "/api/packages/repository/cleanup-preview")]
    [InlineData("POST", "/api/packages/repository/cleanup/missing-preview")]
    [InlineData("POST", "/api/packages/missing-artifact/verify-signature")]
    [InlineData("POST", "/api/deployment-requests")]
    [InlineData("POST", "/api/deployment-requests/missing-request/reviews")]
    [InlineData("POST", "/api/deployment-requests/missing-request/approve")]
    [InlineData("POST", "/api/deployment-requests/missing-request/reject")]
    public async Task Every_state_changing_api_route_rejects_missing_token(string method, string path)
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateAdministratorClient();
        using var request = new HttpRequestMessage(new HttpMethod(method), path);

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }



    [Fact]
    public async Task Package_signature_verification_is_administrator_only()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var administrator = factory.CreateAdministratorClient();
        using var operatorClient = factory.CreateOperatorClient();

        using var administratorResponse = await administrator.PostAsync(
            "/api/packages/missing-artifact/verify-signature", content: null);
        using var operatorResponse = await operatorClient.PostAsync(
            "/api/packages/missing-artifact/verify-signature", content: null);

        Assert.Equal(HttpStatusCode.BadRequest, administratorResponse.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, operatorResponse.StatusCode);
    }

    [Fact]
    public async Task Package_repository_cleanup_is_administrator_only()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var administrator = factory.CreateAdministratorClient();
        using var operatorClient = factory.CreateOperatorClient();

        using var adminResponse = await administrator.PostAsync("/api/packages/repository/cleanup-preview", content: null);
        using var operatorResponse = await operatorClient.PostAsync("/api/packages/repository/cleanup-preview", content: null);

        Assert.Equal(HttpStatusCode.BadRequest, adminResponse.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, operatorResponse.StatusCode);
    }

    [Fact]
    public async Task Publisher_allowlist_is_administrator_only()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var administrator = factory.CreateAdministratorClient();
        using var operatorClient = factory.CreateOperatorClient();
        using var adminResponse = await administrator.GetAsync("/api/publisher-allowlist");
        using var operatorResponse = await operatorClient.GetAsync("/api/publisher-allowlist");
        Assert.Equal(HttpStatusCode.OK, adminResponse.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, operatorResponse.StatusCode);
    }

    [Fact]
    public async Task Lifecycle_catalog_status_is_administrator_only_and_starts_without_an_active_snapshot()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var administrator = factory.CreateAdministratorClient();
        using var viewer = factory.CreateViewerClient();

        using var adminResponse = await administrator.GetAsync("/api/lifecycle-catalog/status");
        Assert.Equal(HttpStatusCode.OK, adminResponse.StatusCode);
        using var statusJson = JsonDocument.Parse(await adminResponse.Content.ReadAsStringAsync());
        Assert.False(statusJson.RootElement.GetProperty("hasActiveSnapshot").GetBoolean());

        using var viewerResponse = await viewer.GetAsync("/api/lifecycle-catalog/status");
        Assert.Equal(HttpStatusCode.Forbidden, viewerResponse.StatusCode);
    }

    [Fact]
    public async Task Viewer_cannot_access_operator_job_history()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateViewerClient();

        using var response = await client.GetAsync("/api/jobs");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Operator_can_access_job_history()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateOperatorClient();

        using var response = await client.GetAsync("/api/jobs");

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Job_history_is_scoped_to_operator_and_visible_across_operators_to_administrator()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        var jobs = factory.Services.GetRequiredService<IManualJobRepository>();
        await jobs.CreateAsync(ManualJobType.OnlineScan, "integration-test",
            [("PC-HISTORY-OWNER", Guid.NewGuid().ToString("D"))], CancellationToken.None);
        await jobs.CreateAsync(ManualJobType.OfflineScan, "another-operator",
            [("PC-HISTORY-OTHER", Guid.NewGuid().ToString("D"))], CancellationToken.None);

        using var operatorClient = factory.CreateOperatorClient();
        using var operatorResponse = await operatorClient.GetAsync("/api/jobs");
        Assert.Equal(HttpStatusCode.OK, operatorResponse.StatusCode);
        using var operatorJson = JsonDocument.Parse(await operatorResponse.Content.ReadAsStringAsync());
        var operatorHistory = operatorJson.RootElement;
        Assert.Equal(JsonValueKind.Array, operatorHistory.ValueKind);
        Assert.Single(operatorHistory.EnumerateArray());
        Assert.Equal("integration-test",
            operatorHistory[0].GetProperty("requestedBy").GetString());

        using var administratorClient = factory.CreateAdministratorClient();
        using var administratorResponse = await administratorClient.GetAsync("/api/jobs");
        Assert.Equal(HttpStatusCode.OK, administratorResponse.StatusCode);
        using var administratorJson = JsonDocument.Parse(await administratorResponse.Content.ReadAsStringAsync());
        var administratorHistory = administratorJson.RootElement;
        Assert.Equal(JsonValueKind.Array, administratorHistory.ValueKind);
        Assert.Equal(2, administratorHistory.GetArrayLength());

        using var limitedResponse = await administratorClient.GetAsync("/api/jobs?take=1");
        Assert.Equal(HttpStatusCode.OK, limitedResponse.StatusCode);
        using var limitedJson = JsonDocument.Parse(await limitedResponse.Content.ReadAsStringAsync());
        Assert.Single(limitedJson.RootElement.EnumerateArray());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    [InlineData(101)]
    public async Task Job_history_rejects_limits_outside_supported_range(int take)
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateOperatorClient();

        using var response = await client.GetAsync($"/api/jobs?take={take}");

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Operator_can_cancel_owned_queued_job_through_http_and_cannot_cancel_it_twice()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateOperatorClient();
        var jobs = factory.Services.GetRequiredService<IManualJobRepository>();
        var created = await jobs.CreateAsync(ManualJobType.OnlineScan, "integration-test",
            [("PC-CANCEL", Guid.NewGuid().ToString("D"))], CancellationToken.None);

        using var tokenResponse = await client.GetAsync("/api/antiforgery/token");
        tokenResponse.EnsureSuccessStatusCode();
        using var tokenJson = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        var requestToken = tokenJson.RootElement.GetProperty("requestToken").GetString();

        using var cancelRequest = new HttpRequestMessage(HttpMethod.Post, $"/api/jobs/{created.Id}/cancel");
        cancelRequest.Headers.Add("RequestVerificationToken", requestToken);
        using var cancelled = await client.SendAsync(cancelRequest);

        Assert.Equal(HttpStatusCode.OK, cancelled.StatusCode);
        using var cancelledJson = JsonDocument.Parse(await cancelled.Content.ReadAsStringAsync());
        Assert.Equal("Cancelled", cancelledJson.RootElement.GetProperty("state").GetString());

        var persisted = await jobs.GetAsync(created.Id, CancellationToken.None);
        Assert.NotNull(persisted);
        Assert.Equal(ManualJobState.Cancelled, persisted.State);
        Assert.Equal(ManualJobState.Cancelled, Assert.Single(persisted.Targets).State);

        using var duplicateRequest = new HttpRequestMessage(HttpMethod.Post, $"/api/jobs/{created.Id}/cancel");
        duplicateRequest.Headers.Add("RequestVerificationToken", requestToken);
        using var duplicate = await client.SendAsync(duplicateRequest);
        Assert.Equal(HttpStatusCode.Conflict, duplicate.StatusCode);
    }

    [Fact]
    public async Task Operator_stop_request_does_not_mark_running_target_cancelled()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateOperatorClient();
        var jobs = factory.Services.GetRequiredService<IManualJobRepository>();
        var created = await jobs.CreateAsync(ManualJobType.OnlineScan, "integration-test",
            [("PC-STOP-REQUEST", Guid.NewGuid().ToString("D"))], CancellationToken.None);
        Assert.True(await jobs.TryTransitionAsync(created.Id, ManualJobState.Queued,
            ManualJobState.Running, "integration-test", "Worker started job.", CancellationToken.None));
        Assert.True(await jobs.TryTransitionTargetAsync(created.Id, "PC-STOP-REQUEST",
            ManualJobState.Queued, ManualJobState.Running, "integration-test",
            "Worker started target.", CancellationToken.None));

        using var tokenResponse = await client.GetAsync("/api/antiforgery/token");
        tokenResponse.EnsureSuccessStatusCode();
        using var tokenJson = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        var requestToken = tokenJson.RootElement.GetProperty("requestToken").GetString();

        using var stopRequest = new HttpRequestMessage(HttpMethod.Post, $"/api/jobs/{created.Id}/cancel");
        stopRequest.Headers.Add("RequestVerificationToken", requestToken);
        using var response = await client.SendAsync(stopRequest);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var responseJson = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal("StopRequested", responseJson.RootElement.GetProperty("state").GetString());

        var persisted = await jobs.GetAsync(created.Id, CancellationToken.None);
        Assert.NotNull(persisted);
        Assert.Equal(ManualJobState.StopRequested, persisted.State);
        Assert.Equal(ManualJobState.Running, Assert.Single(persisted.Targets).State);

        using var duplicateRequest = new HttpRequestMessage(HttpMethod.Post, $"/api/jobs/{created.Id}/cancel");
        duplicateRequest.Headers.Add("RequestVerificationToken", requestToken);
        using var duplicate = await client.SendAsync(duplicateRequest);
        Assert.Equal(HttpStatusCode.Accepted, duplicate.StatusCode);
        using var duplicateJson = JsonDocument.Parse(await duplicate.Content.ReadAsStringAsync());
        Assert.Equal("StopRequested", duplicateJson.RootElement.GetProperty("state").GetString());
        Assert.Contains("already pending", duplicateJson.RootElement.GetProperty("outcome").GetString(),
            StringComparison.OrdinalIgnoreCase);

        var afterDuplicate = await jobs.GetAsync(created.Id, CancellationToken.None);
        Assert.NotNull(afterDuplicate);
        Assert.Equal(ManualJobState.StopRequested, afterDuplicate.State);
        Assert.Equal(ManualJobState.Running, Assert.Single(afterDuplicate.Targets).State);
    }

    [Fact]
    public async Task Administrator_can_read_and_cancel_another_operators_queued_job_through_http()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateAdministratorClient();
        var jobs = factory.Services.GetRequiredService<IManualJobRepository>();
        var created = await jobs.CreateAsync(ManualJobType.OnlineScan, "another-operator",
            [("PC-ADMIN-ACCESS", Guid.NewGuid().ToString("D"))], CancellationToken.None);

        using var readResponse = await client.GetAsync($"/api/jobs/{created.Id}");
        Assert.Equal(HttpStatusCode.OK, readResponse.StatusCode);

        using var tokenResponse = await client.GetAsync("/api/antiforgery/token");
        tokenResponse.EnsureSuccessStatusCode();
        using var tokenJson = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        var requestToken = tokenJson.RootElement.GetProperty("requestToken").GetString();

        using var cancelRequest = new HttpRequestMessage(HttpMethod.Post, $"/api/jobs/{created.Id}/cancel");
        cancelRequest.Headers.Add("RequestVerificationToken", requestToken);
        using var cancelResponse = await client.SendAsync(cancelRequest);

        Assert.Equal(HttpStatusCode.OK, cancelResponse.StatusCode);
        var persisted = await jobs.GetAsync(created.Id, CancellationToken.None);
        Assert.NotNull(persisted);
        Assert.Equal(ManualJobState.Cancelled, persisted.State);
        Assert.Equal(ManualJobState.Cancelled, Assert.Single(persisted.Targets).State);
    }

    [Fact]
    public async Task Operator_cannot_read_another_operators_job_through_http()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateOperatorClient();
        var jobs = factory.Services.GetRequiredService<IManualJobRepository>();
        var created = await jobs.CreateAsync(ManualJobType.OnlineScan, "another-operator",
            [("PC-READ-OWNERSHIP", Guid.NewGuid().ToString("D"))], CancellationToken.None);

        using var response = await client.GetAsync($"/api/jobs/{created.Id}");

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Operator_cannot_cancel_another_operators_queued_job_through_http()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateOperatorClient();
        var jobs = factory.Services.GetRequiredService<IManualJobRepository>();
        var created = await jobs.CreateAsync(ManualJobType.OnlineScan, "another-operator",
            [("PC-OWNERSHIP", Guid.NewGuid().ToString("D"))], CancellationToken.None);

        using var tokenResponse = await client.GetAsync("/api/antiforgery/token");
        tokenResponse.EnsureSuccessStatusCode();
        using var tokenJson = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        var requestToken = tokenJson.RootElement.GetProperty("requestToken").GetString();

        using var cancelRequest = new HttpRequestMessage(HttpMethod.Post, $"/api/jobs/{created.Id}/cancel");
        cancelRequest.Headers.Add("RequestVerificationToken", requestToken);
        using var response = await client.SendAsync(cancelRequest);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        var persisted = await jobs.GetAsync(created.Id, CancellationToken.None);
        Assert.NotNull(persisted);
        Assert.Equal(ManualJobState.Queued, persisted.State);
        Assert.Equal(ManualJobState.Queued, Assert.Single(persisted.Targets).State);

        var audit = factory.Services.GetRequiredService<IAuditReadRepository>();
        var deniedEvents = await audit.GetRecentAsync(
            10, "integration-test", "Manual job access denied", CancellationToken.None);
        Assert.Contains(deniedEvents, entry =>
            entry.Outcome.Contains(created.Id, StringComparison.Ordinal) &&
            entry.Outcome.Contains("requester ownership mismatch", StringComparison.Ordinal));

        using var administrator = factory.CreateAdministratorClient();
        using var detail = await administrator.GetAsync($"/api/admin/manual-jobs/{created.Id}");
        Assert.Equal(HttpStatusCode.OK, detail.StatusCode);
        using var detailJson = JsonDocument.Parse(await detail.Content.ReadAsStringAsync());
        Assert.Contains(detailJson.RootElement.GetProperty("history").EnumerateArray(), entry =>
            entry.GetProperty("action").GetString() == "Manual job access denied");
    }
    [Fact]
    public async Task Administrator_job_console_filters_persisted_jobs_and_returns_details_without_ad_guid()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateAdministratorClient();
        var jobs = factory.Services.GetRequiredService<IManualJobRepository>();
        var matching = await jobs.CreateAsync(ManualJobType.OnlineScan, @"DOMAIN\\alice",
            [("PC-ADMIN-FILTER-01", Guid.NewGuid().ToString("D"))], CancellationToken.None);
        await jobs.CreateAsync(ManualJobType.OfflineScan, @"DOMAIN\\bob",
            [("PC-ADMIN-FILTER-02", Guid.NewGuid().ToString("D"))], CancellationToken.None);

        using var list = await client.GetAsync(
            "/api/admin/manual-jobs?type=OnlineScan&state=Queued&actor=alice&target=FILTER-01&search=PC-ADMIN-FILTER-01");
        Assert.Equal(HttpStatusCode.OK, list.StatusCode);
        using var listJson = JsonDocument.Parse(await list.Content.ReadAsStringAsync());
        var listed = Assert.Single(listJson.RootElement.GetProperty("jobs").EnumerateArray());
        Assert.Equal(matching.Id, listed.GetProperty("id").GetString());
        Assert.Equal("Queued", listed.GetProperty("state").GetString());

        using var detail = await client.GetAsync($"/api/admin/manual-jobs/{matching.Id}");
        Assert.Equal(HttpStatusCode.OK, detail.StatusCode);
        using var detailJson = JsonDocument.Parse(await detail.Content.ReadAsStringAsync());
        var root = detailJson.RootElement;
        Assert.Equal(matching.Id, root.GetProperty("id").GetString());
        Assert.Equal("Queue and persisted workflow state only. No remote endpoint execution evidence is generated by this application.",
            root.GetProperty("evidenceStatus").GetString());
        Assert.False(root.GetProperty("targets")[0].TryGetProperty("adObjectGuid", out _));
    }

    [Fact]
    public async Task Administrator_job_console_pages_through_all_matching_records()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateAdministratorClient();
        var jobs = factory.Services.GetRequiredService<IManualJobRepository>();
        await jobs.CreateAsync(ManualJobType.OnlineScan, "integration-test",
            [("PC-ADMIN-PAGE-01", Guid.NewGuid().ToString("D"))], CancellationToken.None);
        await jobs.CreateAsync(ManualJobType.OnlineScan, "integration-test",
            [("PC-ADMIN-PAGE-02", Guid.NewGuid().ToString("D"))], CancellationToken.None);

        using var first = await client.GetAsync("/api/admin/manual-jobs?take=1");
        Assert.Equal(HttpStatusCode.OK, first.StatusCode);
        using var firstJson = JsonDocument.Parse(await first.Content.ReadAsStringAsync());
        Assert.Single(firstJson.RootElement.GetProperty("jobs").EnumerateArray());
        Assert.True(firstJson.RootElement.GetProperty("hasMore").GetBoolean());
        Assert.Equal(1, firstJson.RootElement.GetProperty("nextSkip").GetInt32());

        using var second = await client.GetAsync("/api/admin/manual-jobs?take=1&skip=1");
        Assert.Equal(HttpStatusCode.OK, second.StatusCode);
        using var secondJson = JsonDocument.Parse(await second.Content.ReadAsStringAsync());
        Assert.Single(secondJson.RootElement.GetProperty("jobs").EnumerateArray());
        Assert.False(secondJson.RootElement.GetProperty("hasMore").GetBoolean());
    }

    [Fact]
    public async Task Administrator_job_console_uses_101st_record_only_as_paging_lookahead()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateAdministratorClient();
        var jobs = factory.Services.GetRequiredService<IManualJobRepository>();

        for (var index = 0; index < 101; index++)
        {
            await jobs.CreateAsync(ManualJobType.OnlineScan, "integration-test",
                [($"PC-ADMIN-LIMIT-{index:000}", Guid.NewGuid().ToString("D"))], CancellationToken.None);
        }

        using var response = await client.GetAsync("/api/admin/manual-jobs?take=100");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        Assert.Equal(100, json.RootElement.GetProperty("jobs").GetArrayLength());
        Assert.True(json.RootElement.GetProperty("hasMore").GetBoolean());
        Assert.Equal(100, json.RootElement.GetProperty("nextSkip").GetInt32());
    }

    [Fact]
    public async Task Administrator_job_details_redact_credential_like_outcome_values()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateAdministratorClient();
        var jobs = factory.Services.GetRequiredService<IManualJobRepository>();
        var created = await jobs.CreateAsync(ManualJobType.OnlineScan, "integration-test",
            [("PC-ADMIN-REDACT", Guid.NewGuid().ToString("D"))], CancellationToken.None);
        Assert.True(await jobs.TryTransitionAsync(created.Id, ManualJobState.Queued,
            ManualJobState.Running, "integration-test", "password=topsecret Bearer abc.def.ghi \"password\":\"json secret\" Authorization: Bearer authsecret access_token=querysecret https://user:uri-secret@example.test/ eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturepayload123456 -----BEGIN PRIVATE KEY----- private-key-material-with-secret",
            CancellationToken.None));
        Assert.True(await jobs.TryTransitionTargetAsync(created.Id, "PC-ADMIN-REDACT",
            ManualJobState.Queued, ManualJobState.Running, "integration-test", "Target started.", CancellationToken.None));
        Assert.True(await jobs.UpdateTargetProgressAsync(created.Id, "PC-ADMIN-REDACT", 43,
            "progress password=progresssecret access_token=progress-token", CancellationToken.None));

        using var response = await client.GetAsync($"/api/admin/manual-jobs/{created.Id}");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("password=[REDACTED]", body, StringComparison.Ordinal);
        Assert.Contains("Bearer [REDACTED]", body, StringComparison.Ordinal);
        Assert.DoesNotContain("topsecret", body, StringComparison.Ordinal);
        Assert.DoesNotContain("abc.def.ghi", body, StringComparison.Ordinal);
        Assert.DoesNotContain("json secret", body, StringComparison.Ordinal);
        Assert.DoesNotContain("authsecret", body, StringComparison.Ordinal);
        Assert.DoesNotContain("querysecret", body, StringComparison.Ordinal);
        Assert.DoesNotContain("uri-secret", body, StringComparison.Ordinal);
        Assert.DoesNotContain("signaturepayload123456", body, StringComparison.Ordinal);
        Assert.DoesNotContain("private-key-material-with-secret", body, StringComparison.Ordinal);
        Assert.DoesNotContain("progresssecret", body, StringComparison.Ordinal);
        Assert.DoesNotContain("progress-token", body, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Administrator_job_console_denies_non_administrators_for_list_and_detail()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateOperatorClient();
        var jobs = factory.Services.GetRequiredService<IManualJobRepository>();
        var created = await jobs.CreateAsync(ManualJobType.OnlineScan, "integration-test",
            [("PC-ADMIN-DENY", Guid.NewGuid().ToString("D"))], CancellationToken.None);

        using var list = await client.GetAsync("/api/admin/manual-jobs");
        using var detail = await client.GetAsync($"/api/admin/manual-jobs/{created.Id}");

        Assert.Equal(HttpStatusCode.Forbidden, list.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, detail.StatusCode);
    }

    [Theory]
    [InlineData("/api/admin/manual-jobs?type=Unknown")]
    [InlineData("/api/admin/manual-jobs?state=Blocked")]
    [InlineData("/api/admin/manual-jobs?take=101")]
    [InlineData("/api/admin/manual-jobs?from=2099-12-31&to=2000-01-01")]
    public async Task Administrator_job_console_rejects_invalid_filters(string path)
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateAdministratorClient();

        using var response = await client.GetAsync(path);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Administrator_job_details_include_append_only_audit_history_for_creation_and_cancellation()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateAdministratorClient();
        var jobs = factory.Services.GetRequiredService<IManualJobRepository>();
        var created = await jobs.CreateAsync(ManualJobType.OnlineScan, "another-operator",
            [("PC-ADMIN-HISTORY", Guid.NewGuid().ToString("D"))], CancellationToken.None);

        using var tokenResponse = await client.GetAsync("/api/antiforgery/token");
        tokenResponse.EnsureSuccessStatusCode();
        using var tokenJson = JsonDocument.Parse(await tokenResponse.Content.ReadAsStringAsync());
        var requestToken = tokenJson.RootElement.GetProperty("requestToken").GetString();
        using var cancelRequest = new HttpRequestMessage(HttpMethod.Post, $"/api/jobs/{created.Id}/cancel");
        cancelRequest.Headers.Add("RequestVerificationToken", requestToken);
        using var cancelled = await client.SendAsync(cancelRequest);
        Assert.Equal(HttpStatusCode.OK, cancelled.StatusCode);

        using var detail = await client.GetAsync($"/api/admin/manual-jobs/{created.Id}");
        Assert.Equal(HttpStatusCode.OK, detail.StatusCode);
        using var detailJson = JsonDocument.Parse(await detail.Content.ReadAsStringAsync());
        var history = detailJson.RootElement.GetProperty("history").EnumerateArray().ToArray();
        Assert.Contains(history, entry => entry.GetProperty("action").GetString() == "Manual scan job queued");
        Assert.Contains(history, entry => entry.GetProperty("action").GetString() == "Manual job cancelled");
        Assert.All(history, entry => Assert.True(entry.GetProperty("id").GetInt64() > 0));
    }

    [Fact]
    public async Task Operator_job_details_redact_credential_like_persisted_outcomes()
    {
        using var factory = new PatchBoltWebApplicationFactory();
        using var client = factory.CreateOperatorClient();
        var jobs = factory.Services.GetRequiredService<IManualJobRepository>();
        var created = await jobs.CreateAsync(ManualJobType.OnlineScan, "integration-test",
            [("PC-OPERATOR-REDACT", Guid.NewGuid().ToString("D"))], CancellationToken.None);
        Assert.True(await jobs.TryTransitionAsync(created.Id, ManualJobState.Queued,
            ManualJobState.Running, "integration-test", "password=topsecret Bearer abc.def.ghi \"password\":\"json secret\" Authorization: Bearer authsecret access_token=querysecret https://user:uri-secret@example.test/ eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.signaturepayload123456",
            CancellationToken.None));

        using var response = await client.GetAsync($"/api/jobs/{created.Id}");
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadAsStringAsync();
        Assert.Contains("password=[REDACTED]", body, StringComparison.Ordinal);
        Assert.Contains("Bearer [REDACTED]", body, StringComparison.Ordinal);
        Assert.DoesNotContain("topsecret", body, StringComparison.Ordinal);
        Assert.DoesNotContain("abc.def.ghi", body, StringComparison.Ordinal);
        Assert.DoesNotContain("json secret", body, StringComparison.Ordinal);
        Assert.DoesNotContain("authsecret", body, StringComparison.Ordinal);
        Assert.DoesNotContain("querysecret", body, StringComparison.Ordinal);
        Assert.DoesNotContain("uri-secret", body, StringComparison.Ordinal);
        Assert.DoesNotContain("signaturepayload123456", body, StringComparison.Ordinal);

        using var historyResponse = await client.GetAsync("/api/jobs");
        Assert.Equal(HttpStatusCode.OK, historyResponse.StatusCode);
        var historyBody = await historyResponse.Content.ReadAsStringAsync();
        Assert.DoesNotContain("topsecret", historyBody, StringComparison.Ordinal);
        Assert.DoesNotContain("authsecret", historyBody, StringComparison.Ordinal);
        Assert.DoesNotContain("querysecret", historyBody, StringComparison.Ordinal);
        Assert.DoesNotContain("uri-secret", historyBody, StringComparison.Ordinal);
        Assert.DoesNotContain("signaturepayload123456", historyBody, StringComparison.Ordinal);
    }

}

internal sealed class PatchBoltWebApplicationFactory(bool failLifecycleRefresh = false) : WebApplicationFactory<Program>
{
    private readonly string _dataDirectory = Path.Combine(
        Path.GetTempPath(), "PatchBolt.Web.Tests", Guid.NewGuid().ToString("N"));

    public HttpClient CreateOperatorClient() => CreateRoleClient("Operator");
    public HttpClient CreateViewerClient() => CreateRoleClient("Viewer");
    public HttpClient CreateAdministratorClient() => CreateRoleClient("Administrator");

    private HttpClient CreateRoleClient(string role)
    {
        var client = CreateClient(new WebApplicationFactoryClientOptions
        {
            BaseAddress = new Uri("https://localhost"),
            AllowAutoRedirect = false
        });
        client.DefaultRequestHeaders.Add("X-Test-User", "integration-test");
        client.DefaultRequestHeaders.Add("X-Test-Role", role);
        return client;
    }

    protected override void ConfigureWebHost(IWebHostBuilder builder)
    {
        builder.UseSetting("PatchBolt:DataDirectory", _dataDirectory);
        builder.ConfigureTestServices(services =>
        {
            services.AddAuthentication(options =>
            {
                options.DefaultAuthenticateScheme = TestAuthenticationHandler.SchemeName;
                options.DefaultChallengeScheme = TestAuthenticationHandler.SchemeName;
                options.DefaultForbidScheme = TestAuthenticationHandler.SchemeName;
            }).AddScheme<AuthenticationSchemeOptions, TestAuthenticationHandler>(
                TestAuthenticationHandler.SchemeName, _ => { });

            if (failLifecycleRefresh)
            {
                services.RemoveAll<IHttpClientFactory>();
                services.AddSingleton<IHttpClientFactory, FailingLifecycleHttpClientFactory>();
            }

            services.AddAuthorization(options =>
            {
                options.AddPolicy(PatchBoltRoles.Viewer, policy =>
                    policy.RequireAuthenticatedUser().RequireClaim("role", "Viewer", "Operator", "Approver", "Administrator"));
                options.AddPolicy(PatchBoltRoles.Operator, policy =>
                    policy.RequireAuthenticatedUser().RequireClaim("role", "Operator", "Approver", "Administrator"));
                options.AddPolicy(PatchBoltRoles.Approver, policy =>
                    policy.RequireAuthenticatedUser().RequireClaim("role", "Approver", "Administrator"));
                options.AddPolicy(PatchBoltRoles.Administrator, policy =>
                    policy.RequireAuthenticatedUser().RequireClaim("role", "Administrator"));
            });
        });
    }

    protected override void Dispose(bool disposing)
    {
        base.Dispose(disposing);
        if (disposing)
        {
            SqliteConnection.ClearAllPools();
            if (Directory.Exists(_dataDirectory))
                Directory.Delete(_dataDirectory, recursive: true);
        }
    }
}

internal sealed class FailingLifecycleHttpClientFactory : IHttpClientFactory
{
    public HttpClient CreateClient(string name) =>
        new(new FailingLifecycleHttpMessageHandler());
}

internal sealed class FailingLifecycleHttpMessageHandler : HttpMessageHandler
{
    protected override Task<HttpResponseMessage> SendAsync(
        HttpRequestMessage request, CancellationToken cancellationToken) =>
        Task.FromResult(new HttpResponseMessage(HttpStatusCode.ServiceUnavailable));
}

internal sealed class TestAuthenticationHandler(
    IOptionsMonitor<AuthenticationSchemeOptions> options,
    Microsoft.Extensions.Logging.ILoggerFactory logger,
    System.Text.Encodings.Web.UrlEncoder encoder)
    : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
{
    public const string SchemeName = "PatchBoltIntegrationTest";

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!Request.Headers.TryGetValue("X-Test-User", out var userName))
            return Task.FromResult(AuthenticateResult.NoResult());

        var role = Request.Headers["X-Test-Role"].FirstOrDefault() ?? "Viewer";
        var claims = new[]
        {
            new Claim(ClaimTypes.Name, userName.ToString()),
            new Claim("role", role)
        };
        var identity = new ClaimsIdentity(claims, SchemeName);
        var ticket = new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName);
        return Task.FromResult(AuthenticateResult.Success(ticket));
    }
}
