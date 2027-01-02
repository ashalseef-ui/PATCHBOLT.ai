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

    public SqlitePackageSignerEvidenceValidator(
        string databasePath,
        string packageDirectory,
        IPackageArtifactRepository packages,
        IPackageSignatureVerifier verifier,
        IPublisherAllowlistRepository allowlist)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(databasePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(packageDirectory);
        _packageDirectory = Path.GetFullPath(packageDirectory);
        _packages = packages;
        _verifier = verifier;
        _allowlist = allowlist;
        _connectionString = new SqliteConnectionStringBuilder
        {
            DataSource = Path.GetFullPath(databasePath),
            Mode = SqliteOpenMode.ReadOnly,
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
        await using var auditConnection = new SqliteConnection(new SqliteConnectionStringBuilder
        {
            DataSource = new SqliteConnectionStringBuilder(_connectionString).DataSource,
            Mode = SqliteOpenMode.ReadWrite,
            Cache = SqliteCacheMode.Shared,
            ForeignKeys = true,
            DefaultTimeout = 10
        }.ToString());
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
        if (!fresh.OperatingSystemTrustValid || !fresh.ArtifactBytesUnchanged)
            return Reject(fresh.Code, fresh.Message, fresh.CheckedUtc);
        if (!fresh.SignerIdentityBoundToVerifiedSignature)
            return Reject("SignerBindingNotAuthoritative",
                "The current Windows verifier has not established a supported, exact binding between the signer certificate and the signature accepted for this artifact.",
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
            fresh.CheckedUtc);
    }

    private static PackageSignerEvidenceValidationResult Reject(
        string code, string message, DateTimeOffset checkedUtc) =>
        new(false, code, message, null, checkedUtc);
}
