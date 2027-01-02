using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Data.Sqlite;
using PatchBolt.Application;

namespace PatchBolt.Infrastructure;

/// <summary>Runs Windows signature verification and persists the trust decision atomically with its audit event.</summary>
public sealed class SqlitePackageSignatureVerificationService : IPackageSignatureVerificationService
{
    private readonly string _databasePath;
    private readonly string _packageDirectory;
    private readonly IPackageArtifactRepository _packages;
    private readonly IPackageSignatureVerifier _verifier;
    private readonly IPublisherAllowlistRepository _allowlist;
    private readonly IPackageSignerEvidenceIntegrityProtector? _integrityProtector;
    private readonly string _connectionString;

    public SqlitePackageSignatureVerificationService(
        string databasePath, string packageDirectory, IPackageArtifactRepository packages,
        IPackageSignatureVerifier verifier, IPublisherAllowlistRepository allowlist,
        IPackageSignerEvidenceIntegrityProtector? integrityProtector = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(packageDirectory);
        _databasePath = Path.GetFullPath(databasePath);
        _packageDirectory = Path.GetFullPath(packageDirectory);
        _packages = packages;
        _verifier = verifier;
        _allowlist = allowlist;
        _integrityProtector = integrityProtector;
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = _databasePath, Mode = SqliteOpenMode.ReadWriteCreate,
            Cache = SqliteCacheMode.Shared, ForeignKeys = true, DefaultTimeout = 10
        }.ToString();
        SqliteSchemaInitializer.Initialize(_databasePath);
    }

    public async Task<PackageSignatureVerificationOutcome?> VerifyAsync(
        string artifactId, string actor, CancellationToken cancellationToken)
    {
        if (!Guid.TryParseExact(artifactId, "N", out _))
            return null;
        if (string.IsNullOrWhiteSpace(actor) || actor.Trim().Length > 256 || actor.Any(char.IsControl))
            throw new ArgumentException("A valid authenticated administrator identity is required.", nameof(actor));

        var artifact = await _packages.GetAsync(artifactId, cancellationToken);
        if (artifact is null) return null;
        if (string.Equals(artifact.SignatureStatus, "Verified", StringComparison.Ordinal))
            throw new InvalidOperationException(
                "A persisted Verified artifact is immutable and cannot be treated as freshly verified by this endpoint. Deployment request and approval flows perform independent signer evidence revalidation.");

        PackageSignatureVerificationResult result;
        var integrity = await _packages.VerifyIntegrityAsync(artifact.Id, cancellationToken);
        if (integrity is null || !integrity.IsIntact)
        {
            result = Reject("ArtifactIntegrityFailed",
                "Stored package bytes do not match the recorded hash and size.", false);
            return await PersistAsync(artifact.Id, artifact.PackageExtension, actor, result, false, null, cancellationToken);
        }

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
                throw new FileNotFoundException("Stored package is missing.", path);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or ArgumentException)
        {
            result = Reject("ArtifactPathUnsafe", "Stored package path could not be safely opened.", false);
            return await PersistAsync(artifact.Id, artifact.PackageExtension, actor, result, false, null, cancellationToken);
        }

        result = await _verifier.VerifyAsync(new PackageSignatureVerificationRequest(
            path, artifact.PackageExtension, artifact.Sha256, artifact.SizeBytes), cancellationToken);

        if (!result.OperatingSystemTrustValid || !result.ArtifactBytesUnchanged)
            return await PersistAsync(artifact.Id, artifact.PackageExtension, actor, result, false, null, cancellationToken);

        if (!result.SignerIdentityBoundToVerifiedSignature)
        {
            var unbound = result with
            {
                Code = "SignerBindingNotAuthoritative",
                Message = "Windows trust succeeded, but the signer certificate has not been proven to belong to the exact signature accepted by the trust provider."
            };
            return await PersistAsync(artifact.Id, artifact.PackageExtension, actor, unbound, false, null, cancellationToken);
        }

        var now = DateTimeOffset.UtcNow;
        if (string.IsNullOrWhiteSpace(result.SignerSubject) ||
            string.IsNullOrWhiteSpace(result.SignerIssuer) ||
            string.IsNullOrWhiteSpace(result.SignerSerialNumber) ||
            result.SignerNotBeforeUtc is null ||
            result.SignerNotAfterUtc is null ||
            !HasTrustedSignerCertificateChain(result) ||
            result.SignerNotBeforeUtc!.Value > result.SignerNotAfterUtc!.Value ||
            now < result.SignerNotBeforeUtc!.Value || now > result.SignerNotAfterUtc!.Value ||
            result.SignatureKind is not ("EmbeddedAuthenticode" or "CatalogAuthenticode") ||
            result.VerifiedSignatureIndex is null or < 0)
        {
            var incomplete = result with
            {
                Code = "SignerCertificateEvidenceIncomplete",
                Message = "A current signer certificate identity, validity interval and signature-kind binding are required."
            };
            return await PersistAsync(artifact.Id, artifact.PackageExtension, actor, incomplete, false, null, cancellationToken);
        }

        var activeEntries = (await _allowlist.GetAllAsync(cancellationToken))
            .Where(entry => entry.RevokedUtc is null)
            .Select(entry => new PublisherAllowlistEntry(entry.Thumbprint, entry.AllowedExtensions))
            .ToArray();

        var acceptedThumbprint = PackagePublisherPolicyRules.NormalizeThumbprint(result.SignerThumbprintSha256);
        var policy = PackagePublisherPolicyRules.Evaluate(
            true, acceptedThumbprint, artifact.PackageExtension, activeEntries);
        if (acceptedThumbprint is null || acceptedThumbprint.Length != 64 || !policy.Accepted)
        {
            var rejected = result with
            {
                Code = acceptedThumbprint is null || acceptedThumbprint.Length != 64
                    ? "SignerSha256ThumbprintRequired" : policy.Code,
                Message = acceptedThumbprint is null || acceptedThumbprint.Length != 64
                    ? "A SHA-256 signer certificate fingerprint is required; SHA-1-only publisher identity is not accepted."
                    : policy.Message,
                OperatingSystemTrustValid = true,
                ArtifactBytesUnchanged = true
            };
            return await PersistAsync(artifact.Id, artifact.PackageExtension, actor, rejected, false, null, cancellationToken);
        }

        if (_integrityProtector is null || !_integrityProtector.IsReady)
        {
            var integrityKeyUnavailable = result with
            {
                Code = "SignerEvidenceIntegrityKeyUnavailable",
                Message = "A separately configured 256-bit signer evidence HMAC key is required before package verification can be promoted."
            };
            return await PersistAsync(artifact.Id, artifact.PackageExtension, actor,
                integrityKeyUnavailable, false, null, cancellationToken);
        }

        var accepted = result with
        {
            Code = "PackageVerified",
            WindowsTrustResult = result.WindowsTrustResult ?? result.Code,
            Message = "Windows trust validation, package integrity and the active publisher allowlist all passed."
        };
        return await PersistAsync(artifact.Id, artifact.PackageExtension, actor, accepted, true, acceptedThumbprint, cancellationToken);
    }

    private async Task<PackageSignatureVerificationOutcome> PersistAsync(
        string artifactId, string packageExtension, string actor, PackageSignatureVerificationResult result,
        bool publisherAccepted, string? acceptedThumbprint, CancellationToken cancellationToken)
    {
        var checkedUtc = DateTimeOffset.UtcNow;
        var verified = result.OperatingSystemTrustValid && result.ArtifactBytesUnchanged &&
            result.SignerIdentityBoundToVerifiedSignature && publisherAccepted &&
            _integrityProtector is { IsReady: true } &&
            acceptedThumbprint is { Length: 64 } &&
            !string.IsNullOrWhiteSpace(result.SignerSubject) &&
            !string.IsNullOrWhiteSpace(result.SignerIssuer) &&
            !string.IsNullOrWhiteSpace(result.SignerSerialNumber) &&
            result.SignerNotBeforeUtc is not null &&
            result.SignerNotAfterUtc is not null &&
            HasTrustedSignerCertificateChain(result) &&
            result.SignerNotBeforeUtc!.Value <= result.SignerNotAfterUtc!.Value &&
            (result.SignatureKind is "EmbeddedAuthenticode" or "CatalogAuthenticode") &&
            result.VerifiedSignatureIndex is >= 0;
        var status = verified ? "Verified" : "Rejected";
        await using var connection = new SqliteConnection(_connectionString);
        await connection.OpenAsync(cancellationToken);
        await using var transaction = connection.BeginTransaction(deferred: false);
        await using var update = connection.CreateCommand();
        update.Transaction = transaction;
        update.CommandText = """
            UPDATE package_artifacts
            SET signature_status = $status,
                signer_subject = $subject,
                signer_thumbprint = $thumbprint,
                signature_checked_utc = $checked,
                os_trust_valid = $osTrust,
                artifact_bytes_unchanged = $bytesUnchanged,
                publisher_policy_accepted = $publisherAccepted
            WHERE id = $id AND signature_status <> 'Verified'
              AND ($verified = 0 OR EXISTS (
                  SELECT 1 FROM publisher_allowlist p
                  WHERE p.revoked_utc IS NULL
                    AND upper(p.thumbprint) = upper($thumbprint)
                    AND instr(',' || lower(p.allowed_extensions) || ',', ',' || lower($extension) || ',') > 0
              ));
            """;
        update.Parameters.AddWithValue("$status", status);
        update.Parameters.AddWithValue("$subject", result.SignerSubject ?? "");
        update.Parameters.AddWithValue("$thumbprint", acceptedThumbprint ?? "");
        update.Parameters.AddWithValue("$checked", checkedUtc.ToString("O"));
        update.Parameters.AddWithValue("$osTrust", result.OperatingSystemTrustValid ? 1 : 0);
        update.Parameters.AddWithValue("$bytesUnchanged", result.ArtifactBytesUnchanged ? 1 : 0);
        update.Parameters.AddWithValue("$publisherAccepted", publisherAccepted ? 1 : 0);
        update.Parameters.AddWithValue("$id", artifactId);
        update.Parameters.AddWithValue("$verified", verified ? 1 : 0);
        update.Parameters.AddWithValue("$extension", packageExtension);
        if (await update.ExecuteNonQueryAsync(cancellationToken) != 1)
            throw new InvalidOperationException("Package trust state changed concurrently or is already immutable.");

        if (verified)
        {
            await using var artifactHash = connection.CreateCommand();
            artifactHash.Transaction = transaction;
            artifactHash.CommandText = "SELECT sha256 FROM package_artifacts WHERE id = $id;";
            artifactHash.Parameters.AddWithValue("$id", artifactId);
            var exactArtifactSha256 = await artifactHash.ExecuteScalarAsync(cancellationToken) as string
                ?? throw new InvalidOperationException("Verified package artifact hash is unavailable.");

            var capturedUtc = checkedUtc;
            var evidencePayload = JsonSerializer.Serialize(new
            {
                artifactId,
                artifactSha256 = exactArtifactSha256,
                signerCertificateSha256 = acceptedThumbprint,
                signerSubject = result.SignerSubject,
                signerIssuer = result.SignerIssuer,
                signerSerialNumber = result.SignerSerialNumber,
                signerNotBeforeUtc = result.SignerNotBeforeUtc,
                signerNotAfterUtc = result.SignerNotAfterUtc,
                signatureKind = result.SignatureKind,
                verifiedSignatureIndex = result.VerifiedSignatureIndex,
                windowsTrustResult = result.WindowsTrustResult ?? result.Code,
                signerCertificateChainJson = result.SignerCertificateChainJson,
                signerChainStatusJson = result.SignerChainStatusJson,
                signerCertificateChainTrusted = result.SignerCertificateChainTrusted,
                revocationPolicy = "WinVerifyTrust:RevokeWholeChain;ProviderFlags:RevocationCheckChainExcludeRoot",
                capturedBy = actor.Trim(),
                capturedUtc
            });
            var evidenceMac = _integrityProtector?.Protect(evidencePayload)
                ?? throw new InvalidOperationException("Package signer evidence HMAC protection is unavailable.");
            var evidenceDigestPayload = JsonSerializer.Serialize(new
            {
                evidencePayload,
                evidenceMac.KeyId,
                evidenceMac.HmacSha256
            });
            var evidenceDigest = Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(evidenceDigestPayload)));

            await using var evidence = connection.CreateCommand();
            evidence.Transaction = transaction;
            evidence.CommandText = """
                INSERT INTO package_signer_evidence
                    (id, artifact_id, artifact_sha256, signer_certificate_sha256,
                     signer_subject, signer_issuer, signer_serial_number,
                     signer_not_before_utc, signer_not_after_utc, signature_kind,
                     verified_signature_index, windows_trust_result,
                     signer_certificate_chain_json, signer_chain_status_json, signer_certificate_chain_trusted,
                     revocation_policy, captured_by, captured_utc, evidence_digest_sha256,
                     evidence_hmac_key_id, evidence_hmac_sha256)
                VALUES
                    ($id, $artifact, $hash, $certificate, $subject, $issuer, $serial,
                     $notBefore, $notAfter, $kind, $index, $trust,
                     $chainJson, $chainStatus, $chainTrusted, $revocation,
                     $actor, $captured, $digest, $hmacKeyId, $hmac);
                """;
            evidence.Parameters.AddWithValue("$id", Guid.NewGuid().ToString("N"));
            evidence.Parameters.AddWithValue("$artifact", artifactId);
            evidence.Parameters.AddWithValue("$hash", exactArtifactSha256);
            evidence.Parameters.AddWithValue("$certificate", acceptedThumbprint!);
            evidence.Parameters.AddWithValue("$subject", result.SignerSubject!);
            evidence.Parameters.AddWithValue("$issuer", result.SignerIssuer!);
            evidence.Parameters.AddWithValue("$serial", result.SignerSerialNumber!);
            evidence.Parameters.AddWithValue("$notBefore", result.SignerNotBeforeUtc!.Value.ToString("O"));
            evidence.Parameters.AddWithValue("$notAfter", result.SignerNotAfterUtc!.Value.ToString("O"));
            evidence.Parameters.AddWithValue("$kind", result.SignatureKind!);
            evidence.Parameters.AddWithValue("$index", result.VerifiedSignatureIndex!.Value);
            evidence.Parameters.AddWithValue("$trust", result.WindowsTrustResult ?? result.Code);
            evidence.Parameters.AddWithValue("$chainJson", result.SignerCertificateChainJson!);
            evidence.Parameters.AddWithValue("$chainStatus", result.SignerChainStatusJson!);
            evidence.Parameters.AddWithValue("$chainTrusted", result.SignerCertificateChainTrusted == true ? 1 : 0);
            evidence.Parameters.AddWithValue("$revocation", "WinVerifyTrust:RevokeWholeChain;ProviderFlags:RevocationCheckChainExcludeRoot");
            evidence.Parameters.AddWithValue("$actor", actor.Trim());
            evidence.Parameters.AddWithValue("$captured", capturedUtc.ToString("O"));
            evidence.Parameters.AddWithValue("$digest", evidenceDigest);
            evidence.Parameters.AddWithValue("$hmacKeyId", evidenceMac.KeyId);
            evidence.Parameters.AddWithValue("$hmac", evidenceMac.HmacSha256);
            await evidence.ExecuteNonQueryAsync(cancellationToken);
        }

        await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor.Trim(),
            verified ? "Package signature verified" : "Package signature rejected",
            $"Artifact {artifactId}; status {status}; code {result.Code}; OS trust {result.OperatingSystemTrustValid}; bytes unchanged {result.ArtifactBytesUnchanged}; publisher accepted {publisherAccepted}; signer {acceptedThumbprint ?? "unavailable"}.",
            checkedUtc, cancellationToken, $"package-artifact:{artifactId}");
        await transaction.CommitAsync(cancellationToken);

        return new PackageSignatureVerificationOutcome(artifactId, status, result.Code, result.Message,
            result.OperatingSystemTrustValid, result.ArtifactBytesUnchanged, publisherAccepted,
            result.SignerSubject, acceptedThumbprint, checkedUtc);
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

    private static PackageSignatureVerificationResult Reject(string code, string message, bool bytesUnchanged) =>
        new(false, bytesUnchanged, code, message, null, null, null, DateTimeOffset.UtcNow);
}
