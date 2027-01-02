using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

/// <summary>
/// Revalidates persisted package signer evidence against the current artifact bytes,
/// current Windows trust result and current publisher allowlist. Cached status alone
/// is never sufficient for a deployment request or approval.
/// </summary>
public sealed class SqlitePackageSignerEvidenceValidator : IPackageSignerEvidenceValidator
{
    private readonly string _packageDirectory;
    private readonly string _connectionString;
    private readonly IPackageArtifactRepository _packages;
    private readonly IPackageSignatureVerifier _verifier;
    private readonly IPublisherAllowlistRepository _allowlist;
    private readonly IPackageSignerEvidenceIntegrityProtector? _integrityProtector;

    public SqlitePackageSignerEvidenceValidator(
        string databasePath,
        string packageDirectory,
        IPackageArtifactRepository packages,
        IPackageSignatureVerifier verifier,
        IPublisherAllowlistRepository allowlist,
        IPackageSignerEvidenceIntegrityProtector? integrityProtector = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(packageDirectory);
        _packageDirectory = Path.GetFullPath(packageDirectory);
        _packages = packages;
        _verifier = verifier;
        _allowlist = allowlist;
        _integrityProtector = integrityProtector;
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = Path.GetFullPath(databasePath),
            Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared,
            ForeignKeys = true,
            DefaultTimeout = 10
        }.ToString();
    }

    public async Task<PackageSignerEvidenceValidationResult> ValidateAsync(
        string artifactId,
        string actor,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(actor) || actor.Trim().Length > 256 || actor.Any(char.IsControl))
            throw new ArgumentException("A valid authenticated actor identity is required.", nameof(actor));

        var result = await ValidateCoreAsync(artifactId, cancellationToken);
        await using var auditConnection = new SqliteConnection(_connectionString);
        await auditConnection.OpenAsync(cancellationToken);
        await using var auditTransaction = auditConnection.BeginTransaction(deferred: false);
        await SqliteAuditTransactionWriter.InsertAsync(
            auditConnection, auditTransaction, actor.Trim(),
            result.Accepted ? "Package signer evidence revalidated" : "Package signer evidence revalidation rejected",
            $"Artifact {artifactId}; accepted {result.Accepted}; code {result.Code}; signer SHA-256 {result.SignerThumbprintSha256 ?? "unavailable"}.",
            result.CheckedUtc, cancellationToken, $"package-artifact:{artifactId}");
        await auditTransaction.CommitAsync(cancellationToken);
        return result;
    }

    private async Task<PackageSignerEvidenceValidationResult> ValidateCoreAsync(
        string artifactId,
        CancellationToken cancellationToken)
    {
        var now = DateTimeOffset.UtcNow;
        var integrityProtector = _integrityProtector;
        if (integrityProtector is null || !integrityProtector.IsReady)
            return Reject("SignerEvidenceIntegrityKeyUnavailable",
                "A separately configured package signer evidence HMAC key is required for authoritative revalidation.", now);
        if (!Guid.TryParseExact(artifactId, "N", out _))
            return Reject("ArtifactIdInvalid", "A valid package artifact identifier is required.", now);

        var artifact = await _packages.GetAsync(artifactId, cancellationToken);
        if (artifact is null)
            return Reject("ArtifactMissing", "The selected package artifact no longer exists.", now);

        var integrity = await _packages.VerifyIntegrityAsync(artifact.Id, cancellationToken);
        if (integrity is null || !integrity.IsIntact ||
            !string.Equals(integrity.ExpectedSha256, artifact.Sha256, StringComparison.OrdinalIgnoreCase) ||
            integrity.ActualSizeBytes != artifact.SizeBytes)
            return Reject("ArtifactIntegrityFailed", "The exact stored package bytes do not match the recorded SHA-256 and size.", now);

        string path;
        try
        {
            path = Path.GetFullPath(Path.Combine(_packageDirectory, artifact.StoredRelativePath));
            var relative = Path.GetRelativePath(_packageDirectory, path);
            if (Path.IsPathRooted(relative) || relative == ".." ||
                relative.StartsWith(".." + Path.DirectorySeparatorChar, StringComparison.Ordinal) ||
                relative.StartsWith(".." + Path.AltDirectorySeparatorChar, StringComparison.Ordinal))
                throw new IOException("Package path escapes the configured repository.");
            PackageStoragePathGuard.EnsureNoReparsePointInPath(path);
            if (!File.Exists(path))
                throw new FileNotFoundException("Stored package is missing.");
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException)
        {
            _ = exception;
            return Reject("ArtifactPathUnsafe", "The stored package path could not be safely opened.", now);
        }

        var fresh = await _verifier.VerifyAsync(new PackageSignatureVerificationRequest(
            path, artifact.PackageExtension, artifact.Sha256, artifact.SizeBytes), cancellationToken);
        now = DateTimeOffset.UtcNow;
        if (fresh.CheckedUtc > now.AddMinutes(2) || now - fresh.CheckedUtc > TimeSpan.FromMinutes(2))
            return Reject("SignerEvidenceStale",
                "The Windows signature verification timestamp is outside the allowed two-minute freshness window.",
                fresh.CheckedUtc);
        if (!fresh.OperatingSystemTrustValid || !fresh.ArtifactBytesUnchanged)
            return Reject(fresh.Code, fresh.Message, fresh.CheckedUtc);
        if (!fresh.SignerIdentityBoundToVerifiedSignature)
            return Reject("SignerBindingNotAuthoritative",
                "The current Windows verifier has not established a supported, exact binding between the signer certificate and the signature accepted for this artifact.",
                fresh.CheckedUtc);
        if (!HasTrustedSignerCertificateChain(fresh))
            return Reject("SignerCertificateChainEvidenceMissing",
                "Fresh verification did not provide a complete, trusted signer certificate chain and clean chain status evidence.",
                fresh.CheckedUtc);

        var freshThumbprint = PackagePublisherPolicyRules.NormalizeThumbprint(fresh.SignerThumbprintSha256);
        if (freshThumbprint is null || freshThumbprint.Length != 64 ||
            string.IsNullOrWhiteSpace(fresh.SignerSubject))
            return Reject("SignerIdentityIncomplete",
                "Windows trust succeeded, but a complete SHA-256 signer certificate identity was not available.", fresh.CheckedUtc);

        string? storedThumbprint;
        string? storedSubject;
        string? storedHash;
        long storedSize;
        string storedStatus;
        int osTrust;
        int bytesUnchanged;
        int publisherAccepted;
        await using (var connection = new SqliteConnection(_connectionString))
        {
            await connection.OpenAsync(cancellationToken);
            await using var command = connection.CreateCommand();
            command.CommandText = """
                SELECT signature_status, signer_thumbprint, signer_subject, sha256, size_bytes,
                       os_trust_valid, artifact_bytes_unchanged, publisher_policy_accepted
                FROM package_artifacts WHERE id = $id;
                """;
            command.Parameters.AddWithValue("$id", artifact.Id);
            await using var reader = await command.ExecuteReaderAsync(cancellationToken);
            if (!await reader.ReadAsync(cancellationToken))
                return Reject("ArtifactMissing", "The selected package artifact no longer exists.", fresh.CheckedUtc);
            storedStatus = reader.GetString(0);
            storedThumbprint = reader.IsDBNull(1) ? null : reader.GetString(1);
            storedSubject = reader.IsDBNull(2) ? null : reader.GetString(2);
            storedHash = reader.GetString(3);
            storedSize = reader.GetInt64(4);
            osTrust = reader.GetInt32(5);
            bytesUnchanged = reader.GetInt32(6);
            publisherAccepted = reader.GetInt32(7);
        }

        var pinnedThumbprint = PackagePublisherPolicyRules.NormalizeThumbprint(storedThumbprint);
        if (!string.Equals(storedStatus, "Verified", StringComparison.Ordinal) ||
            osTrust != 1 || bytesUnchanged != 1 || publisherAccepted != 1 ||
            pinnedThumbprint is null || pinnedThumbprint.Length != 64 ||
            !string.Equals(storedHash, artifact.Sha256, StringComparison.OrdinalIgnoreCase) ||
            storedSize != artifact.SizeBytes ||
            !string.Equals(pinnedThumbprint, freshThumbprint, StringComparison.Ordinal) ||
            !string.Equals(storedSubject, fresh.SignerSubject, StringComparison.Ordinal))
            return Reject("PersistedSignerEvidenceMismatch",
                "Persisted signer evidence is missing, incomplete or does not match fresh verification of the exact artifact.", fresh.CheckedUtc);

        string? evidenceArtifactHash = null;
        string? evidenceCertificateHash = null;
        string? evidenceSubject = null;
        string? evidenceIssuer = null;
        string? evidenceSerial = null;
        string? evidenceNotBeforeText = null;
        string? evidenceNotAfterText = null;
        string? evidenceKind = null;
        int? evidenceSignatureIndex = null;
        string? evidenceTrustResult = null;
        string? evidenceCertificateChainJson = null;
        string? evidenceChainStatusJson = null;
        int? evidenceCertificateChainTrusted = null;
        string? evidenceRevocationPolicy = null;
        string? evidenceActor = null;
        string? evidenceCapturedText = null;
        string? evidenceDigest = null;
        string? evidenceHmacKeyId = null;
        string? evidenceHmacSha256 = null;
        await using (var evidenceConnection = new SqliteConnection(_connectionString))
        {
            await evidenceConnection.OpenAsync(cancellationToken);
            await using var evidenceCommand = evidenceConnection.CreateCommand();
            evidenceCommand.CommandText = """
                SELECT artifact_sha256, signer_certificate_sha256, signer_subject, signer_issuer,
                       signer_serial_number, signer_not_before_utc, signer_not_after_utc,
                       signature_kind, verified_signature_index, windows_trust_result,
                       signer_certificate_chain_json, signer_chain_status_json, signer_certificate_chain_trusted,
                       revocation_policy, captured_by, captured_utc, evidence_digest_sha256,
                       evidence_hmac_key_id, evidence_hmac_sha256
                FROM package_signer_evidence WHERE artifact_id = $id;
                """;
            evidenceCommand.Parameters.AddWithValue("$id", artifact.Id);
            await using var evidenceReader = await evidenceCommand.ExecuteReaderAsync(cancellationToken);
            if (await evidenceReader.ReadAsync(cancellationToken))
            {
                evidenceArtifactHash = evidenceReader.GetString(0);
                evidenceCertificateHash = evidenceReader.GetString(1);
                evidenceSubject = evidenceReader.GetString(2);
                evidenceIssuer = evidenceReader.GetString(3);
                evidenceSerial = evidenceReader.GetString(4);
                evidenceNotBeforeText = evidenceReader.GetString(5);
                evidenceNotAfterText = evidenceReader.GetString(6);
                evidenceKind = evidenceReader.GetString(7);
                evidenceSignatureIndex = evidenceReader.GetInt32(8);
                evidenceTrustResult = evidenceReader.GetString(9);
                evidenceCertificateChainJson = evidenceReader.GetString(10);
                evidenceChainStatusJson = evidenceReader.GetString(11);
                evidenceCertificateChainTrusted = evidenceReader.GetInt32(12);
                evidenceRevocationPolicy = evidenceReader.GetString(13);
                evidenceActor = evidenceReader.GetString(14);
                evidenceCapturedText = evidenceReader.GetString(15);
                evidenceDigest = evidenceReader.GetString(16);
                evidenceHmacKeyId = evidenceReader.GetString(17);
                evidenceHmacSha256 = evidenceReader.GetString(18);
            }
        }

        if (evidenceArtifactHash is null || evidenceCertificateHash is null ||
            evidenceSubject is null || evidenceIssuer is null || evidenceSerial is null ||
            evidenceNotBeforeText is null || evidenceNotAfterText is null ||
            evidenceKind is null || evidenceSignatureIndex is null ||
            evidenceTrustResult is null || evidenceCertificateChainJson is null ||
            evidenceChainStatusJson is null || evidenceCertificateChainTrusted is null ||
            evidenceCertificateChainTrusted != 1 || evidenceRevocationPolicy is null ||
            evidenceActor is null || evidenceCapturedText is null || evidenceDigest is null ||
            string.IsNullOrWhiteSpace(evidenceHmacKeyId) || string.IsNullOrWhiteSpace(evidenceHmacSha256))
            return Reject("PersistedSignerCertificateEvidenceMissing",
                "The package has no complete append-only signer certificate evidence record.", fresh.CheckedUtc);

        DateTimeOffset evidenceNotBefore;
        DateTimeOffset evidenceNotAfter;
        DateTimeOffset evidenceCaptured;
        try
        {
            evidenceNotBefore = DateTimeOffset.Parse(evidenceNotBeforeText, System.Globalization.CultureInfo.InvariantCulture);
            evidenceNotAfter = DateTimeOffset.Parse(evidenceNotAfterText, System.Globalization.CultureInfo.InvariantCulture);
            evidenceCaptured = DateTimeOffset.Parse(evidenceCapturedText, System.Globalization.CultureInfo.InvariantCulture);
        }
        catch (FormatException)
        {
            return Reject("PersistedSignerCertificateEvidenceInvalid",
                "Persisted signer certificate validity or capture timestamps are invalid.", fresh.CheckedUtc);
        }

        var expectedEvidencePayload = JsonSerializer.Serialize(new
        {
            artifactId = artifact.Id,
            artifactSha256 = evidenceArtifactHash,
            signerCertificateSha256 = evidenceCertificateHash,
            signerSubject = evidenceSubject,
            signerIssuer = evidenceIssuer,
            signerSerialNumber = evidenceSerial,
            signerNotBeforeUtc = evidenceNotBefore,
            signerNotAfterUtc = evidenceNotAfter,
            signatureKind = evidenceKind,
            verifiedSignatureIndex = evidenceSignatureIndex,
            windowsTrustResult = evidenceTrustResult,
            signerCertificateChainJson = evidenceCertificateChainJson,
            signerChainStatusJson = evidenceChainStatusJson,
            signerCertificateChainTrusted = evidenceCertificateChainTrusted == 1,
            revocationPolicy = evidenceRevocationPolicy,
            capturedBy = evidenceActor,
            capturedUtc = evidenceCaptured
        });
        if (!integrityProtector.Verify(evidenceHmacKeyId!, expectedEvidencePayload, evidenceHmacSha256!))
            return Reject("PersistedSignerEvidenceHmacInvalid",
                "The persisted signer evidence HMAC is invalid or its key is unavailable.", fresh.CheckedUtc);

        var evidenceDigestPayload = JsonSerializer.Serialize(new
        {
            evidencePayload = expectedEvidencePayload,
            KeyId = evidenceHmacKeyId,
            HmacSha256 = evidenceHmacSha256
        });
        var expectedEvidenceDigest = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(evidenceDigestPayload)));
        if (!string.Equals(expectedEvidenceDigest, evidenceDigest, StringComparison.Ordinal) ||
            !string.Equals(evidenceArtifactHash, artifact.Sha256, StringComparison.OrdinalIgnoreCase) ||
            !string.Equals(evidenceCertificateHash, freshThumbprint, StringComparison.Ordinal) ||
            !string.Equals(evidenceSubject, fresh.SignerSubject, StringComparison.Ordinal) ||
            !string.Equals(evidenceIssuer, fresh.SignerIssuer, StringComparison.Ordinal) ||
            !string.Equals(evidenceSerial, fresh.SignerSerialNumber, StringComparison.OrdinalIgnoreCase) ||
            evidenceNotBefore != fresh.SignerNotBeforeUtc ||
            evidenceNotAfter != fresh.SignerNotAfterUtc ||
            !string.Equals(evidenceKind, fresh.SignatureKind, StringComparison.Ordinal) ||
            evidenceSignatureIndex != fresh.VerifiedSignatureIndex ||
            !string.Equals(evidenceTrustResult, fresh.WindowsTrustResult ?? fresh.Code, StringComparison.Ordinal) ||
            !string.Equals(evidenceCertificateChainJson, fresh.SignerCertificateChainJson, StringComparison.Ordinal) ||
            !string.Equals(evidenceChainStatusJson, fresh.SignerChainStatusJson, StringComparison.Ordinal) ||
            fresh.SignerCertificateChainTrusted is not true ||
            !string.Equals(evidenceRevocationPolicy,
                "WinVerifyTrust:RevokeWholeChain;ProviderFlags:RevocationCheckChainExcludeRoot",
                StringComparison.Ordinal) ||
            evidenceNotBefore > evidenceNotAfter ||
            now < evidenceNotBefore || now > evidenceNotAfter)
            return Reject("PersistedSignerCertificateEvidenceMismatch",
                "Persisted certificate evidence is corrupted, expired or does not match fresh verification of the exact package.", fresh.CheckedUtc);

        var activeEntries = (await _allowlist.GetAllAsync(cancellationToken))
            .Where(entry => entry.RevokedUtc is null)
            .Select(entry => new PublisherAllowlistEntry(entry.Thumbprint, entry.AllowedExtensions))
            .ToArray();
        var policy = PackagePublisherPolicyRules.Evaluate(true, freshThumbprint, artifact.PackageExtension, activeEntries);
        if (!policy.Accepted)
            return Reject(policy.Code, policy.Message, fresh.CheckedUtc);

        return new PackageSignerEvidenceValidationResult(
            true,
            "AuthoritativeSignerEvidenceRevalidated",
            "The exact stored package bytes, fresh Windows trust result, persisted SHA-256 signer identity and current publisher allowlist all match.",
            freshThumbprint,
            fresh.CheckedUtc,
            artifact.Sha256,
            artifact.SizeBytes,
            evidenceDigest);
    }

    private static bool HasTrustedSignerCertificateChain(PackageSignatureVerificationResult result)
    {
        if (result.SignerCertificateChainTrusted is not true ||
            string.IsNullOrWhiteSpace(result.SignerThumbprintSha256) ||
            string.IsNullOrWhiteSpace(result.SignerCertificateChainJson) ||
            string.IsNullOrWhiteSpace(result.SignerChainStatusJson))
            return false;

        try
        {
            using var chain = JsonDocument.Parse(result.SignerCertificateChainJson);
            if (chain.RootElement.ValueKind != JsonValueKind.Array || chain.RootElement.GetArrayLength() == 0)
                return false;
            var expectedLeaf = PackagePublisherPolicyRules.NormalizeThumbprint(result.SignerThumbprintSha256);
            var first = chain.RootElement[0];
            if (!first.TryGetProperty("CertificateSha256", out var leafHash) ||
                leafHash.ValueKind != JsonValueKind.String ||
                !string.Equals(leafHash.GetString(), expectedLeaf, StringComparison.OrdinalIgnoreCase))
                return false;
            foreach (var element in chain.RootElement.EnumerateArray())
            {
                if (!element.TryGetProperty("CertificateSha256", out var certificateHash) ||
                    certificateHash.ValueKind != JsonValueKind.String)
                    return false;
                var value = certificateHash.GetString();
                if (value is null || value.Length != 64 || !value.All(Uri.IsHexDigit))
                    return false;
            }
            using var statuses = JsonDocument.Parse(result.SignerChainStatusJson);
            return statuses.RootElement.ValueKind == JsonValueKind.Array &&
                   statuses.RootElement.GetArrayLength() == 0;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    private static PackageSignerEvidenceValidationResult Reject(
        string code, string message, DateTimeOffset checkedUtc) =>
        new(false, code, message, null, checkedUtc);
}
