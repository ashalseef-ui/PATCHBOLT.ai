using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

/// <summary>
/// Append-only signed-evidence history. A key held outside SQLite authenticates
/// every row, so direct database edits are detected during reads.
/// </summary>
public sealed class SqlitePackageApplicabilityEvidenceStore : IPackageApplicabilityEvidenceStore
{
    private readonly string _connectionString;
    private readonly IPackageApplicabilityEvidenceIntegrityProtector _integrityProtector;

    public SqlitePackageApplicabilityEvidenceStore(string databasePath, byte[] integrityKey)
        : this(databasePath, CreateLegacyProtector(integrityKey))
    {
    }

    public SqlitePackageApplicabilityEvidenceStore(
        string databasePath,
        IPackageApplicabilityEvidenceIntegrityProtector integrityProtector)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        ArgumentNullException.ThrowIfNull(integrityProtector);
        if (!integrityProtector.IsReady)
            throw new ArgumentException("A separately provisioned applicability evidence HMAC key ring with an active 256-bit key is required.", nameof(integrityProtector));
        _integrityProtector = integrityProtector;
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = databasePath, Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared, ForeignKeys = true, DefaultTimeout = 10
        }.ToString();
        SqliteSchemaInitializer.Initialize(databasePath);
    }

    private static IPackageApplicabilityEvidenceIntegrityProtector CreateLegacyProtector(byte[] integrityKey)
    {
        if (integrityKey is null || integrityKey.Length < 32)
            throw new ArgumentException("A separately provisioned evidence integrity key of at least 256 bits is required.", nameof(integrityKey));
        return new EnvironmentPackageApplicabilityEvidenceIntegrityProtector(
            "legacy=" + Convert.ToBase64String(integrityKey), "legacy");
    }

    public async Task AppendAsync(
        PackageApplicabilityEvidenceDocument document,
        SignedPackageApplicabilityEvidence signedEvidence,
        string payloadSha256,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(document);
        ArgumentNullException.ThrowIfNull(signedEvidence);
        var payload = Convert.FromBase64String(signedEvidence.PayloadBase64);
        var actualDigest = Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant();
        if (!string.Equals(actualDigest, payloadSha256, StringComparison.Ordinal) ||
            !string.Equals(document.EvidenceId, document.EvidenceId.Trim(), StringComparison.Ordinal))
            throw new CryptographicException("Evidence payload digest is inconsistent.");
        var canonicalPayload = Canonicalize(document.EvidenceId, document.PackageSha256.ToLowerInvariant(),
            UpdateIdentityRules.Normalize(document.UpdateIdentity),
            signedEvidence.KeyId, signedEvidence.PayloadBase64, signedEvidence.SignatureBase64,
            signedEvidence.RetrievedFrom, payloadSha256,
            document.RetrievedUtc.ToUniversalTime().ToString("O"),
            document.ExpiresUtc.ToUniversalTime().ToString("O"));
        var mac = _integrityProtector.Protect(canonicalPayload)
            ?? throw new CryptographicException("Applicability evidence HMAC key ring is not ready.");
        var hmac = mac.KeyId + ":" + mac.HmacSha256;

        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            INSERT INTO package_applicability_evidence
                (evidence_id, package_sha256, update_identity, key_id, payload_base64,
                 signature_base64, retrieved_from, payload_sha256, record_hmac, retrieved_utc, expires_utc)
            VALUES ($id, $package, $update, $key, $payload, $signature, $source,
                    $digest, $hmac, $retrieved, $expires);
            """;
        command.Parameters.AddWithValue("$id", document.EvidenceId);
        command.Parameters.AddWithValue("$package", document.PackageSha256.ToLowerInvariant());
        command.Parameters.AddWithValue("$update", UpdateIdentityRules.Normalize(document.UpdateIdentity));
        command.Parameters.AddWithValue("$key", signedEvidence.KeyId);
        command.Parameters.AddWithValue("$payload", signedEvidence.PayloadBase64);
        command.Parameters.AddWithValue("$signature", signedEvidence.SignatureBase64);
        command.Parameters.AddWithValue("$source", signedEvidence.RetrievedFrom);
        command.Parameters.AddWithValue("$digest", payloadSha256);
        command.Parameters.AddWithValue("$hmac", hmac);
        command.Parameters.AddWithValue("$retrieved", document.RetrievedUtc.ToUniversalTime().ToString("O"));
        command.Parameters.AddWithValue("$expires", document.ExpiresUtc.ToUniversalTime().ToString("O"));
        await command.ExecuteNonQueryAsync(cancellationToken);
    }

    public async Task<PersistedSignedApplicabilityEvidence?> GetLatestAsync(
        string packageSha256, string updateIdentity, EndpointApplicabilityProfile endpoint,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(endpoint);
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var command = connection.CreateCommand();
        command.CommandText = """
            SELECT evidence_id, package_sha256, update_identity, key_id, payload_base64,
                   signature_base64, retrieved_from, payload_sha256, record_hmac,
                   retrieved_utc, expires_utc
            FROM package_applicability_evidence
            WHERE package_sha256 = $package COLLATE NOCASE AND update_identity = $update
            ORDER BY retrieved_utc ASC, rowid ASC;
            """;
        command.Parameters.AddWithValue("$package", packageSha256);
        command.Parameters.AddWithValue("$update", UpdateIdentityRules.Normalize(updateIdentity));
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        PersistedSignedApplicabilityEvidence? latest = null;
        PackageApplicabilityEvidenceDocument? baseline = null;
        while (await reader.ReadAsync(cancellationToken))
        {
            var item = new PersistedSignedApplicabilityEvidence(
                reader.GetString(0), reader.GetString(1), reader.GetString(2), reader.GetString(3),
                reader.GetString(4), reader.GetString(5), reader.GetString(6), reader.GetString(7), reader.GetString(8));
            var retrieved = reader.GetString(9);
            var expires = reader.GetString(10);
            string expected;
            try
            {
                var canonicalPayload = Canonicalize(item.EvidenceId, item.PackageSha256, item.UpdateIdentity,
                    item.KeyId, item.PayloadBase64, item.SignatureBase64, item.RetrievedFrom,
                    item.PayloadSha256, retrieved, expires);
                var separator = item.RecordHmac.IndexOf(':');
                var integrityKeyId = separator > 0 ? item.RecordHmac[..separator] : "legacy";
                var suppliedMac = separator > 0 ? item.RecordHmac[(separator + 1)..] : item.RecordHmac;
                if (!_integrityProtector.Verify(integrityKeyId, canonicalPayload, suppliedMac))
                    throw new CryptographicException("Persisted applicability evidence integrity verification failed.");
                var payload = Convert.FromBase64String(item.PayloadBase64);
                var digest = Convert.ToHexString(SHA256.HashData(payload)).ToLowerInvariant();
                if (!string.Equals(digest, item.PayloadSha256, StringComparison.Ordinal))
                    throw new CryptographicException("Persisted applicability evidence payload was tampered with.");
                var document = JsonSerializer.Deserialize<PackageApplicabilityEvidenceDocument>(payload)
                    ?? throw new CryptographicException("Persisted applicability evidence payload is malformed.");
                if (!string.Equals(document.EvidenceId, item.EvidenceId, StringComparison.Ordinal) ||
                    !string.Equals(document.PackageSha256, item.PackageSha256, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(UpdateIdentityRules.Normalize(document.UpdateIdentity), item.UpdateIdentity, StringComparison.Ordinal) ||
                    !string.Equals(document.RetrievedUtc.ToUniversalTime().ToString("O"), retrieved, StringComparison.Ordinal) ||
                    !string.Equals(document.ExpiresUtc.ToUniversalTime().ToString("O"), expires, StringComparison.Ordinal))
                    throw new CryptographicException("Persisted applicability evidence columns do not match the signed payload.");
                if (!string.Equals(document.WindowsProduct, endpoint.WindowsProduct, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(document.Edition, endpoint.Edition, StringComparison.OrdinalIgnoreCase) ||
                    !string.Equals(document.Architecture, endpoint.Architecture, StringComparison.OrdinalIgnoreCase))
                    continue;

                if (baseline is null)
                {
                    if (document.SupersedesEvidenceId is not null)
                        throw new InvalidDataException("Applicability evidence supersedes an unknown prior record.");
                }
                else
                {
                    var claimsChanged =
                        !string.Equals(baseline.SourceId, document.SourceId, StringComparison.Ordinal) ||
                        !string.Equals(baseline.WindowsProduct, document.WindowsProduct, StringComparison.Ordinal) ||
                        !string.Equals(baseline.Edition, document.Edition, StringComparison.Ordinal) ||
                        !string.Equals(baseline.Architecture, document.Architecture, StringComparison.Ordinal) ||
                        baseline.MinimumBuild != document.MinimumBuild ||
                        baseline.MaximumBuild != document.MaximumBuild ||
                        !string.Equals(latest!.KeyId, item.KeyId, StringComparison.Ordinal);
                    if (claimsChanged && !string.Equals(document.SupersedesEvidenceId, baseline.EvidenceId, StringComparison.Ordinal))
                        throw new InvalidDataException("Conflicting signed applicability evidence exists without explicit source supersession.");
                    if (document.SupersedesEvidenceId is not null &&
                        !string.Equals(document.SupersedesEvidenceId, baseline.EvidenceId, StringComparison.Ordinal))
                        throw new InvalidDataException("Applicability evidence supersession chain is broken.");
                }
                baseline = document;
                latest = item;
            }
            catch (FormatException exception)
            {
                throw new CryptographicException("Persisted applicability evidence encoding is invalid.", exception);
            }
        }
        return latest;
    }

    private static string Canonicalize(params string[] fields) =>
        string.Join("\n", fields);
}
