using System.Net;
using System.Text.Json;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class SignedJsonApplicabilityProviderTests
{
    private const string PackageHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    private const string UpdateIdentity = "11111111-1111-1111-1111-111111111111:7";

    [Fact]
    public async Task Request_binds_all_exact_package_update_and_endpoint_profile_values()
    {
        Uri? requestedUri = null;
        using var client = new HttpClient(new StubHandler((request, _) =>
        {
            requestedUri = request.RequestUri;
            var body = JsonSerializer.Serialize(new
            {
                KeyId = "fixture-key",
                Payload = Convert.ToBase64String(new byte[] { 1, 2, 3 }),
                Signature = Convert.ToBase64String(new byte[] { 4, 5, 6 })
            });
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(body),
                RequestMessage = request
            });
        }));
        var provider = new SignedJsonPackageApplicabilityEvidenceProvider(
            client,
            "https://updates.example.test/v1/evidence",
            "https://updates.example.test/v1/");

        var evidence = await provider.GetEvidenceAsync(
            new PackageApplicabilityEvidenceRequest(
                PackageHash,
                UpdateIdentity,
                new EndpointApplicabilityProfile("Windows 11", "Enterprise", "x64", "26100")),
            CancellationToken.None);

        Assert.NotNull(requestedUri);
        var query = requestedUri!.Query;
        Assert.Contains("packageSha256=" + PackageHash, query, StringComparison.Ordinal);
        Assert.Contains("updateIdentity=" + Uri.EscapeDataString(UpdateIdentity), query, StringComparison.Ordinal);
        Assert.Contains("windowsProduct=Windows%2011", query, StringComparison.Ordinal);
        Assert.Contains("edition=Enterprise", query, StringComparison.Ordinal);
        Assert.Contains("architecture=x64", query, StringComparison.Ordinal);
        Assert.Contains("build=26100", query, StringComparison.Ordinal);
        Assert.Equal("fixture-key", evidence!.KeyId);
    }

    [Fact]
    public async Task Response_from_outside_configured_source_prefix_is_rejected()
    {
        using var client = new HttpClient(new StubHandler((request, _) =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"KeyId\":\"k\",\"Payload\":\"AQ==\",\"Signature\":\"AQ==\"}"),
                RequestMessage = new HttpRequestMessage(
                    HttpMethod.Get, "https://attacker.example.test/v1/evidence")
            };
            return Task.FromResult(response);
        }));
        var provider = new SignedJsonPackageApplicabilityEvidenceProvider(
            client,
            "https://updates.example.test/v1/evidence",
            "https://updates.example.test/v1/");

        await Assert.ThrowsAsync<InvalidDataException>(() => provider.GetEvidenceAsync(
            new PackageApplicabilityEvidenceRequest(
                PackageHash,
                UpdateIdentity,
                new EndpointApplicabilityProfile("Windows 11", "Enterprise", "x64", "26100")),
            CancellationToken.None));
    }

    [Fact]
    public async Task Response_from_sibling_path_that_only_shares_prefix_text_is_rejected()
    {
        using var client = new HttpClient(new StubHandler((request, _) =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"KeyId\":\"k\",\"Payload\":\"AQ==\",\"Signature\":\"AQ==\"}"),
                RequestMessage = new HttpRequestMessage(
                    HttpMethod.Get, "https://updates.example.test/v1-evil/evidence")
            };
            return Task.FromResult(response);
        }));
        var provider = new SignedJsonPackageApplicabilityEvidenceProvider(
            client,
            "https://updates.example.test/v1/evidence",
            "https://updates.example.test/v1/");

        await Assert.ThrowsAsync<InvalidDataException>(() => provider.GetEvidenceAsync(
            new PackageApplicabilityEvidenceRequest(
                PackageHash,
                UpdateIdentity,
                new EndpointApplicabilityProfile("Windows 11", "Enterprise", "x64", "26100")),
            CancellationToken.None));
    }

    [Fact]
    public async Task Provider_timeout_is_cancellable_and_does_not_return_evidence()
    {
        using var client = new HttpClient(new StubHandler(async (_, cancellationToken) =>
        {
            await Task.Delay(Timeout.InfiniteTimeSpan, cancellationToken);
            throw new InvalidOperationException("Unreachable");
        }))
        {
            Timeout = TimeSpan.FromMilliseconds(25)
        };
        var provider = new SignedJsonPackageApplicabilityEvidenceProvider(
            client,
            "https://updates.example.test/v1/evidence",
            "https://updates.example.test/v1/");

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => provider.GetEvidenceAsync(
            new PackageApplicabilityEvidenceRequest(
                PackageHash,
                UpdateIdentity,
                new EndpointApplicabilityProfile("Windows 11", "Enterprise", "x64", "26100")),
            CancellationToken.None));
    }

    [Fact]
    public async Task Malformed_and_oversized_envelopes_are_rejected()
    {
        using var malformedClient = new HttpClient(new StubHandler((request, _) =>
            Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{not-json"),
                RequestMessage = request
            })));
        var malformedProvider = new SignedJsonPackageApplicabilityEvidenceProvider(
            malformedClient,
            "https://updates.example.test/v1/evidence",
            "https://updates.example.test/v1/");
        await Assert.ThrowsAsync<JsonException>(() => malformedProvider.GetEvidenceAsync(
            new PackageApplicabilityEvidenceRequest(
                PackageHash,
                UpdateIdentity,
                new EndpointApplicabilityProfile("Windows 11", "Enterprise", "x64", "26100")),
            CancellationToken.None));

        using var oversizedClient = new HttpClient(new StubHandler((request, _) =>
        {
            var response = new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new ByteArrayContent(new byte[384 * 1024 + 1]),
                RequestMessage = request
            };
            response.Content.Headers.ContentLength = 384 * 1024 + 1;
            return Task.FromResult(response);
        }));
        var oversizedProvider = new SignedJsonPackageApplicabilityEvidenceProvider(
            oversizedClient,
            "https://updates.example.test/v1/evidence",
            "https://updates.example.test/v1/");
        await Assert.ThrowsAsync<InvalidDataException>(() => oversizedProvider.GetEvidenceAsync(
            new PackageApplicabilityEvidenceRequest(
                PackageHash,
                UpdateIdentity,
                new EndpointApplicabilityProfile("Windows 11", "Enterprise", "x64", "26100")),
            CancellationToken.None));
    }

    private sealed class StubHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> send)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(
            HttpRequestMessage request, CancellationToken cancellationToken) =>
            send(request, cancellationToken);
    }
}
