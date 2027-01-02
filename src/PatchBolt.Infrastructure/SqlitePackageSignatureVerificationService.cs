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
    private readonly string _connectionString;

    public SqlitePackageSignatureVerificationService(
        string databasePath, string packageDirectory, IPackageArtifactRepository packages,
        IPackageSignatureVerifier verifier, IPublisherAllowlistRepository allowlist)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(packageDirectory);
        _databasePath = Path.GetFullPath(databasePath);
        _packageDirectory = Path.GetFullPath(packageDirectory);
        _packages = packages;
        _verifier = verifier;
        _allowlist = allowlist;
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
            return new PackageSignatureVerificationOutcome(artifact.Id, "Verified", "AlreadyVerified",
                "This artifact is already verified and immutable. No trust fields were changed.",
                true, true, true, null, null, DateTimeOffset.UtcNow);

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

        var accepted = result with
        {
            Code = "PackageVerified",
            Message = "Windows trust validation, package integrity and the active publisher allowlist all passed."
        };
        return await PersistAsync(artifact.Id, artifact.PackageExtension, actor, accepted, true, acceptedThumbprint, cancellationToken);
    }

    private async Task<PackageSignatureVerificationOutcome> PersistAsync(
        string artifactId, string packageExtension, string actor, PackageSignatureVerificationResult result,
        bool publisherAccepted, string? acceptedThumbprint, CancellationToken cancellationToken)
    {
        var checkedUtc = DateTimeOffset.UtcNow;
        var verified = result.OperatingSystemTrustValid && result.ArtifactBytesUnchanged && publisherAccepted &&
            !string.IsNullOrWhiteSpace(acceptedThumbprint);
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

        await SqliteAuditTransactionWriter.InsertAsync(connection, transaction, actor.Trim(),
            verified ? "Package signature verified" : "Package signature rejected",
            $"Artifact {artifactId}; status {status}; code {result.Code}; OS trust {result.OperatingSystemTrustValid}; bytes unchanged {result.ArtifactBytesUnchanged}; publisher accepted {publisherAccepted}; signer {acceptedThumbprint ?? "unavailable"}.",
            checkedUtc, cancellationToken, $"package-artifact:{artifactId}");
        await transaction.CommitAsync(cancellationToken);

        return new PackageSignatureVerificationOutcome(artifactId, status, result.Code, result.Message,
            result.OperatingSystemTrustValid, result.ArtifactBytesUnchanged, publisherAccepted,
            result.SignerSubject, acceptedThumbprint, checkedUtc);
    }

    private static PackageSignatureVerificationResult Reject(string code, string message, bool bytesUnchanged) =>
        new(false, bytesUnchanged, code, message, null, null, null, DateTimeOffset.UtcNow);
}
