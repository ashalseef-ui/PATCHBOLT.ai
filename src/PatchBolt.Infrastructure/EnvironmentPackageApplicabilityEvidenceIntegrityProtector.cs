using System.Security.Cryptography;
using System.Text;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

/// <summary>
/// HMAC key ring for applicability evidence. Keep old key IDs configured while
/// records authenticated with them remain in the database; new rows use the
/// configured active key. Keys must be provisioned outside SQLite and source control.
/// </summary>
public sealed class EnvironmentPackageApplicabilityEvidenceIntegrityProtector
    : IPackageApplicabilityEvidenceIntegrityProtector
{
    private readonly IReadOnlyDictionary<string, byte[]> _keys;
    private readonly string? _activeKeyId;

    public EnvironmentPackageApplicabilityEvidenceIntegrityProtector(
        string? keySetConfiguration,
        string? activeKeyId)
    {
        var keys = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(keySetConfiguration))
        {
            foreach (var entry in keySetConfiguration.Split(';',
                         StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var separator = entry.IndexOf('=');
                if (separator <= 0 || separator == entry.Length - 1)
                    throw new InvalidOperationException("Applicability evidence HMAC key configuration contains an invalid entry.");

                var keyId = entry[..separator].Trim();
                if (!IsValidKeyId(keyId))
                    throw new InvalidOperationException("Applicability evidence HMAC key IDs must contain only ASCII letters, digits, dot, underscore or hyphen and be at most 64 characters.");

                byte[] key;
                try { key = Convert.FromBase64String(entry[(separator + 1)..].Trim()); }
                catch (FormatException exception)
                {
                    throw new InvalidOperationException($"Applicability evidence HMAC key '{keyId}' is not valid Base64.", exception);
                }

                if (key.Length != 32)
                    throw new InvalidOperationException($"Applicability evidence HMAC key '{keyId}' must be exactly 256 bits.");
                if (!keys.TryAdd(keyId, key))
                    throw new InvalidOperationException($"Applicability evidence HMAC key ID '{keyId}' is duplicated.");
            }
        }

        _keys = keys;
        _activeKeyId = string.IsNullOrWhiteSpace(activeKeyId) ? null : activeKeyId.Trim();
        if (_activeKeyId is not null && !keys.ContainsKey(_activeKeyId))
            throw new InvalidOperationException("The active applicability evidence HMAC key ID is not present in the configured key set.");
    }

    public bool IsReady => _activeKeyId is not null && _keys.ContainsKey(_activeKeyId);

    public PackageApplicabilityEvidenceMac? Protect(string canonicalPayload)
    {
        ArgumentNullException.ThrowIfNull(canonicalPayload);
        if (!IsReady || _activeKeyId is null)
            return null;

        var mac = HMACSHA256.HashData(_keys[_activeKeyId], Encoding.UTF8.GetBytes(canonicalPayload));
        return new PackageApplicabilityEvidenceMac(_activeKeyId, Convert.ToHexString(mac).ToLowerInvariant());
    }

    public bool Verify(string canonicalPayload, string hmacSha256)
    {
        if (string.IsNullOrWhiteSpace(canonicalPayload) || string.IsNullOrWhiteSpace(hmacSha256))
            return false;

        byte[] supplied;
        try { supplied = Convert.FromHexString(hmacSha256); }
        catch (FormatException) { return false; }
        if (supplied.Length != 32)
            return false;

        var payload = Encoding.UTF8.GetBytes(canonicalPayload);
        var matched = false;
        // The fixed-width SQLite MAC column predates key IDs. Try every retained
        // key so historical rows remain verifiable during rotation without a
        // destructive schema migration or a widened integrity field.
        foreach (var key in _keys.Values)
        {
            var expected = HMACSHA256.HashData(key, payload);
            matched |= CryptographicOperations.FixedTimeEquals(expected, supplied);
        }
        return matched;
    }

    private static bool IsValidKeyId(string value) =>
        value.Length is > 0 and <= 64 &&
        value.All(character => char.IsAsciiLetterOrDigit(character) || character is '.' or '_' or '-');
}
