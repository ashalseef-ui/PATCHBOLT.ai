using System.Security.Cryptography;
using System.Text;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

/// <summary>
/// HMAC protection for package signer evidence. Keys are supplied by the host
/// outside SQLite as semicolon-separated keyId=Base64 pairs. Retain old keys
/// during rotation so evidence written with previous key IDs remains verifiable.
/// </summary>
public sealed class EnvironmentPackageSignerEvidenceIntegrityProtector
    : IPackageSignerEvidenceIntegrityProtector
{
    private readonly IReadOnlyDictionary<string, byte[]> _keys;
    private readonly string? _activeKeyId;

    public EnvironmentPackageSignerEvidenceIntegrityProtector(
        string? keySetConfiguration,
        string? activeKeyId)
    {
        var keys = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        if (!string.IsNullOrWhiteSpace(keySetConfiguration))
        {
            foreach (var entry in keySetConfiguration.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                var separator = entry.IndexOf('=');
                if (separator <= 0 || separator == entry.Length - 1)
                    throw new InvalidOperationException("Package signer evidence HMAC key configuration contains an invalid entry.");

                var keyId = entry[..separator].Trim();
                if (!IsValidKeyId(keyId))
                    throw new InvalidOperationException("Package signer evidence HMAC key IDs must contain only ASCII letters, digits, dot, underscore or hyphen and be at most 64 characters.");

                byte[] key;
                try { key = Convert.FromBase64String(entry[(separator + 1)..].Trim()); }
                catch (FormatException exception)
                {
                    throw new InvalidOperationException($"Package signer evidence HMAC key '{keyId}' is not valid Base64.", exception);
                }

                if (key.Length != 32)
                    throw new InvalidOperationException($"Package signer evidence HMAC key '{keyId}' must be exactly 256 bits.");
                if (!keys.TryAdd(keyId, key))
                    throw new InvalidOperationException($"Package signer evidence HMAC key ID '{keyId}' is duplicated.");
            }
        }

        _keys = keys;
        _activeKeyId = string.IsNullOrWhiteSpace(activeKeyId) ? null : activeKeyId.Trim();
        if (_activeKeyId is not null && !keys.ContainsKey(_activeKeyId))
            throw new InvalidOperationException("The active package signer evidence HMAC key ID is not present in the configured key set.");
    }

    public bool IsReady => _activeKeyId is not null && _keys.ContainsKey(_activeKeyId);

    public bool CanVerify(string keyId) =>
        !string.IsNullOrWhiteSpace(keyId) && _keys.ContainsKey(keyId);

    public PackageSignerEvidenceMac? Protect(string canonicalPayload)
    {
        ArgumentNullException.ThrowIfNull(canonicalPayload);
        if (!IsReady || _activeKeyId is null)
            return null;

        var key = _keys[_activeKeyId];
        var mac = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(canonicalPayload));
        return new PackageSignerEvidenceMac(_activeKeyId, Convert.ToHexString(mac));
    }

    public bool Verify(string keyId, string canonicalPayload, string hmacSha256)
    {
        if (string.IsNullOrWhiteSpace(keyId) || string.IsNullOrWhiteSpace(canonicalPayload) ||
            string.IsNullOrWhiteSpace(hmacSha256) || !_keys.TryGetValue(keyId, out var key))
            return false;

        byte[] supplied;
        try { supplied = Convert.FromHexString(hmacSha256); }
        catch (FormatException) { return false; }
        if (supplied.Length != 32)
            return false;

        var expected = HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(canonicalPayload));
        return CryptographicOperations.FixedTimeEquals(expected, supplied);
    }

    private static bool IsValidKeyId(string value) =>
        value.Length is > 0 and <= 64 &&
        value.All(character => char.IsAsciiLetterOrDigit(character) ||
                               character is '.' or '_' or '-');
}
