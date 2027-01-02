using System.Net;
using System.Text.Json;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

/// <summary>
/// Retrieves a signed evidence envelope from one configured HTTPS source. Authority
/// is established only by the independently provisioned ECDSA trust anchor.
/// </summary>
public sealed class SignedJsonPackageApplicabilityEvidenceProvider : IPackageApplicabilityEvidenceProvider
{
    private const int MaximumEnvelopeBytes = 384 * 1024;
    private readonly HttpClient _client;
    private readonly Uri _endpoint;
    private readonly string _sourceUriPrefix;

    public SignedJsonPackageApplicabilityEvidenceProvider(
        HttpClient client, string endpoint, string sourceUriPrefix)
    {
        _client = client ?? throw new ArgumentNullException(nameof(client));
        if (!Uri.TryCreate(endpoint, UriKind.Absolute, out var parsed) ||
            parsed.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(parsed.UserInfo) ||
            !string.IsNullOrEmpty(parsed.Query) || !string.IsNullOrEmpty(parsed.Fragment))
            throw new ArgumentException("Applicability evidence endpoint must be an absolute HTTPS URI.", nameof(endpoint));
        if (!Uri.TryCreate(sourceUriPrefix, UriKind.Absolute, out var prefix) ||
            prefix.Scheme != Uri.UriSchemeHttps || !string.IsNullOrEmpty(prefix.UserInfo) ||
            !string.IsNullOrEmpty(prefix.Query) || !string.IsNullOrEmpty(prefix.Fragment) ||
            !string.Equals(prefix.Host, parsed.Host, StringComparison.OrdinalIgnoreCase) ||
            prefix.Port != parsed.Port || !IsPathWithinPrefix(parsed.AbsolutePath, prefix.AbsolutePath))
            throw new ArgumentException("The endpoint must be inside the configured HTTPS provenance prefix.", nameof(sourceUriPrefix));
        _endpoint = parsed;
        _sourceUriPrefix = sourceUriPrefix;
    }

    public async Task<SignedPackageApplicabilityEvidence?> GetEvidenceAsync(
        PackageApplicabilityEvidenceRequest request, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (!PackageArtifactRules.IsValidSha256(request.PackageSha256) ||
            !UpdateIdentityRules.IsValid(request.UpdateIdentity))
            throw new ArgumentException("An exact package hash and UpdateID/revision are required.", nameof(request));

        var builder = new UriBuilder(_endpoint);
        var existingQuery = builder.Query.TrimStart('?');
        var requestQuery = "packageSha256=" + Uri.EscapeDataString(request.PackageSha256.ToLowerInvariant()) +
            "&updateIdentity=" + Uri.EscapeDataString(UpdateIdentityRules.Normalize(request.UpdateIdentity)) +
            "&windowsProduct=" + Uri.EscapeDataString(request.Endpoint.WindowsProduct) +
            "&edition=" + Uri.EscapeDataString(request.Endpoint.Edition) +
            "&architecture=" + Uri.EscapeDataString(request.Endpoint.Architecture) +
            "&build=" + Uri.EscapeDataString(request.Endpoint.Build);
        builder.Query = string.IsNullOrEmpty(existingQuery) ? requestQuery : existingQuery + "&" + requestQuery;
        using var message = new HttpRequestMessage(HttpMethod.Get, builder.Uri);
        message.Headers.Accept.ParseAdd("application/json");
        using var response = await _client.SendAsync(message, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
        response.EnsureSuccessStatusCode();
        var finalUri = response.RequestMessage?.RequestUri;
        if (finalUri is null || !IsWithinPrefix(finalUri, _sourceUriPrefix))
            throw new InvalidDataException("Applicability evidence response redirected outside the configured source.");
        if (response.Content.Headers.ContentLength is > MaximumEnvelopeBytes)
            throw new InvalidDataException("Applicability evidence envelope exceeds the allowed size.");

        await using var stream = await response.Content.ReadAsStreamAsync(cancellationToken);
        await using var buffer = new MemoryStream();
        var chunk = new byte[16 * 1024];
        while (true)
        {
            var count = await stream.ReadAsync(chunk, cancellationToken);
            if (count == 0) break;
            if (buffer.Length + count > MaximumEnvelopeBytes)
                throw new InvalidDataException("Applicability evidence envelope exceeds the allowed size.");
            await buffer.WriteAsync(chunk.AsMemory(0, count), cancellationToken);
        }
        var envelope = JsonSerializer.Deserialize<SignedEnvelope>(buffer.ToArray(),
            new JsonSerializerOptions { PropertyNameCaseInsensitive = false, UnmappedMemberHandling = System.Text.Json.Serialization.JsonUnmappedMemberHandling.Disallow });
        if (envelope is null || string.IsNullOrWhiteSpace(envelope.KeyId) ||
            string.IsNullOrWhiteSpace(envelope.Payload) || string.IsNullOrWhiteSpace(envelope.Signature))
            throw new InvalidDataException("Applicability evidence response is malformed.");
        return new SignedPackageApplicabilityEvidence(envelope.KeyId, envelope.Payload, envelope.Signature, finalUri.AbsoluteUri);
    }

    private static bool IsWithinPrefix(Uri candidate, string prefixText)
    {
        var prefix = new Uri(prefixText);
        return candidate.Scheme == Uri.UriSchemeHttps &&
            string.Equals(candidate.Host, prefix.Host, StringComparison.OrdinalIgnoreCase) &&
            candidate.Port == prefix.Port && IsPathWithinPrefix(candidate.AbsolutePath, prefix.AbsolutePath);
    }

    private static bool IsPathWithinPrefix(string candidatePath, string prefixPath)
    {
        var normalizedPrefix = prefixPath.TrimEnd('/');
        return normalizedPrefix.Length == 0 ||
            string.Equals(candidatePath, normalizedPrefix, StringComparison.Ordinal) ||
            candidatePath.StartsWith(normalizedPrefix + "/", StringComparison.Ordinal);
    }

    private static bool IsPathWithinPrefix(string candidatePath, string prefixPath)
    {
        var normalizedPrefix = prefixPath.TrimEnd('/');
        return normalizedPrefix.Length == 0 ||
            string.Equals(candidatePath, normalizedPrefix, StringComparison.Ordinal) ||
            candidatePath.StartsWith(normalizedPrefix + "/", StringComparison.Ordinal);
    }

    private sealed record SignedEnvelope(string KeyId, string Payload, string Signature);
}
