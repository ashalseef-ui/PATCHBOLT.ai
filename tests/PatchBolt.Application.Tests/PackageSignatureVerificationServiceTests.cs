using System.Security.Cryptography;
using Microsoft.Data.Sqlite;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class PackageSignatureVerificationServiceTests
{
    [Fact]
    public async Task Trusted_allowlisted_signer_promotes_intact_package_and_audits()
    {
        var root = Path.Combine(Path.GetTempPath(), "patchbolt-signature-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var database = Path.Combine(root, "patchbolt.db");
        try
        {
            SqliteSchemaInitializer.Initialize(database);
            var packages = new SqlitePackageArtifactRepository(database, Path.Combine(root, "packages"));
            var allowlist = new SqlitePublisherAllowlistRepository(database);
            var bytes = System.Text.Encoding.UTF8.GetBytes("test package fixture");
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            using var content = new MemoryStream(bytes);
            var artifact = await packages.StoreAsync(content, "fixture.msu", hash,
                @"DOMAIN\operator", CancellationToken.None);

            var signerSha1 = new string('A', 40);
            var signerSha256 = new string('B', 64);
            await allowlist.AddAsync(signerSha256, [".msu"], @"DOMAIN\administrator", CancellationToken.None);
            var verifier = new StubSignatureVerifier(new PackageSignatureVerificationResult(
                true, true, "CatalogTrusted", "Trusted test signature", "CN=Trusted Publisher",
                signerSha1, signerSha256, DateTimeOffset.UtcNow, true,
                "CN=Trusted Issuing CA", "01AB23CD",
                DateTimeOffset.UtcNow.AddYears(-1), DateTimeOffset.UtcNow.AddYears(1),
                "CatalogAuthenticode", 0, null, ChainJson(signerSha256), "[]", true));
            var service = new SqlitePackageSignatureVerificationService(
                database, Path.Combine(root, "packages"), packages, verifier, allowlist, PackageSignerEvidenceTestSupport.CreateProtector());

            var result = await service.VerifyAsync(artifact.Id, @"DOMAIN\administrator", CancellationToken.None);

            Assert.NotNull(result);
            Assert.Equal("Verified", result!.SignatureStatus);
            Assert.True(result.OperatingSystemTrustValid);
            Assert.True(result.ArtifactBytesUnchanged);
            Assert.True(result.PublisherPolicyAccepted);
            Assert.Equal(signerSha256, result.SignerThumbprint);
            Assert.Equal("Verified", (await packages.GetAsync(artifact.Id, CancellationToken.None))!.SignatureStatus);

            await using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadOnly
            }.ToString());
            await connection.OpenAsync();
            await using var audit = connection.CreateCommand();
            audit.CommandText = "SELECT COUNT(*) FROM audit_events WHERE action = 'Package signature verified';";
            Assert.Equal(1L, (long)(await audit.ExecuteScalarAsync())!);

            await using var chainEvidence = connection.CreateCommand();
            chainEvidence.CommandText = """
                SELECT signer_certificate_chain_json, signer_chain_status_json, signer_certificate_chain_trusted
                FROM package_signer_evidence WHERE artifact_id = $artifact;
                """;
            chainEvidence.Parameters.AddWithValue("$artifact", artifact.Id);
            await using var chainReader = await chainEvidence.ExecuteReaderAsync();
            Assert.True(await chainReader.ReadAsync());
            Assert.Equal(ChainJson(signerSha256), chainReader.GetString(0));
            Assert.Equal("[]", chainReader.GetString(1));
            Assert.Equal(1, chainReader.GetInt32(2));
        }
        finally { DeleteDirectory(root); }
    }

    [Fact]
    public async Task Signer_identity_without_explicit_signature_binding_never_promotes_package()
    {
        var root = Path.Combine(Path.GetTempPath(), "patchbolt-signature-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var database = Path.Combine(root, "patchbolt.db");
        try
        {
            SqliteSchemaInitializer.Initialize(database);
            var packages = new SqlitePackageArtifactRepository(database, Path.Combine(root, "packages"));
            var allowlist = new SqlitePublisherAllowlistRepository(database);
            var bytes = System.Text.Encoding.UTF8.GetBytes("unbound signer fixture");
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            using var content = new MemoryStream(bytes);
            var artifact = await packages.StoreAsync(content, "fixture.msu", hash,
                @"DOMAIN\operator", CancellationToken.None);
            var signer = new string('B', 64);
            await allowlist.AddAsync(signer, [".msu"], @"DOMAIN\administrator", CancellationToken.None);

            // The optional binding assertion defaults to false even when a certificate is present.
            var verifier = new StubSignatureVerifier(new PackageSignatureVerificationResult(
                true, true, "CatalogTrusted", "Windows accepted the catalog", "CN=Trusted Publisher",
                new string('A', 40), signer, DateTimeOffset.UtcNow,
                false, "CN=Trusted Issuing CA", "01AB23CD",
                DateTimeOffset.UtcNow.AddYears(-1), DateTimeOffset.UtcNow.AddYears(1),
                "CatalogAuthenticode", 0, null, ChainJson(signer), "[]", true));
            var service = new SqlitePackageSignatureVerificationService(
                database, Path.Combine(root, "packages"), packages, verifier, allowlist, PackageSignerEvidenceTestSupport.CreateProtector());

            var result = await service.VerifyAsync(artifact.Id, @"DOMAIN\administrator", CancellationToken.None);

            Assert.NotNull(result);
            Assert.Equal("Rejected", result!.SignatureStatus);
            Assert.Equal("SignerBindingNotAuthoritative", result.Code);
            Assert.NotEqual("Verified", (await packages.GetAsync(artifact.Id, CancellationToken.None))!.SignatureStatus);
        }
        finally { DeleteDirectory(root); }
    }

    [Fact]
    public async Task Missing_external_hmac_key_blocks_package_promotion()
    {
        var root = Path.Combine(Path.GetTempPath(), "patchbolt-signature-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var database = Path.Combine(root, "patchbolt.db");
        try
        {
            SqliteSchemaInitializer.Initialize(database);
            var packages = new SqlitePackageArtifactRepository(database, Path.Combine(root, "packages"));
            var allowlist = new SqlitePublisherAllowlistRepository(database);
            var bytes = System.Text.Encoding.UTF8.GetBytes("missing hmac key fixture");
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            using var content = new MemoryStream(bytes);
            var artifact = await packages.StoreAsync(content, "fixture.msu", hash,
                @"DOMAIN\operator", CancellationToken.None);
            var signer = new string('C', 64);
            await allowlist.AddAsync(signer, [".msu"], @"DOMAIN\administrator", CancellationToken.None);
            var verifier = new StubSignatureVerifier(new PackageSignatureVerificationResult(
                true, true, "CatalogTrusted", "Windows accepted the catalog", "CN=Trusted Publisher",
                new string('A', 40), signer, DateTimeOffset.UtcNow, true,
                "CN=Trusted Issuing CA", "01AB23CD",
                DateTimeOffset.UtcNow.AddYears(-1), DateTimeOffset.UtcNow.AddYears(1),
                "CatalogAuthenticode", 0, "CatalogTrusted", ChainJson(signer), "[]", true));
            var service = new SqlitePackageSignatureVerificationService(
                database, Path.Combine(root, "packages"), packages, verifier, allowlist);

            var result = await service.VerifyAsync(artifact.Id, @"DOMAIN\administrator", CancellationToken.None);

            Assert.NotNull(result);
            Assert.Equal("Rejected", result!.SignatureStatus);
            Assert.Equal("SignerEvidenceIntegrityKeyUnavailable", result.Code);
            Assert.NotEqual("Verified", (await packages.GetAsync(artifact.Id, CancellationToken.None))!.SignatureStatus);
        }
        finally { DeleteDirectory(root); }
    }


    [Fact]
    public async Task Empty_signer_chain_is_rejected_even_when_chain_flag_claims_trusted()
    {
        var root = Path.Combine(Path.GetTempPath(), "patchbolt-signature-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var database = Path.Combine(root, "patchbolt.db");
        try
        {
            SqliteSchemaInitializer.Initialize(database);
            var packages = new SqlitePackageArtifactRepository(database, Path.Combine(root, "packages"));
            var allowlist = new SqlitePublisherAllowlistRepository(database);
            var bytes = System.Text.Encoding.UTF8.GetBytes("empty chain fixture");
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            using var content = new MemoryStream(bytes);
            var artifact = await packages.StoreAsync(content, "fixture.msu", hash,
                @"DOMAIN\operator", CancellationToken.None);
            var signer = new string('B', 64);
            await allowlist.AddAsync(signer, [".msu"], @"DOMAIN\administrator", CancellationToken.None);
            var verifier = new StubSignatureVerifier(new PackageSignatureVerificationResult(
                true, true, "AuthenticodeTrusted", "Windows accepted the signature", "CN=Trusted Publisher",
                new string('A', 40), signer, DateTimeOffset.UtcNow, true,
                "CN=Trusted Issuing CA", "01AB23CD",
                DateTimeOffset.UtcNow.AddYears(-1), DateTimeOffset.UtcNow.AddYears(1),
                "EmbeddedAuthenticode", 0, "AuthenticodeTrusted", "[]", "[]", true));
            var service = new SqlitePackageSignatureVerificationService(
                database, Path.Combine(root, "packages"), packages, verifier, allowlist, PackageSignerEvidenceTestSupport.CreateProtector());

            var result = await service.VerifyAsync(artifact.Id, @"DOMAIN\administrator", CancellationToken.None);

            Assert.NotNull(result);
            Assert.Equal("Rejected", result!.SignatureStatus);
            Assert.Equal("SignerCertificateEvidenceIncomplete", result.Code);
            Assert.NotEqual("Verified", (await packages.GetAsync(artifact.Id, CancellationToken.None))!.SignatureStatus);
        }
        finally { DeleteDirectory(root); }
    }

    [Fact]
    public async Task Revoked_publisher_between_policy_read_and_persistence_is_rejected()
    {
        var root = Path.Combine(Path.GetTempPath(), "patchbolt-signature-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var database = Path.Combine(root, "patchbolt.db");
        try
        {
            SqliteSchemaInitializer.Initialize(database);
            var packages = new SqlitePackageArtifactRepository(database, Path.Combine(root, "packages"));
            var allowlist = new SqlitePublisherAllowlistRepository(database);
            var bytes = System.Text.Encoding.UTF8.GetBytes("revocation race fixture");
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            using var content = new MemoryStream(bytes);
            var artifact = await packages.StoreAsync(content, "fixture.msu", hash,
                @"DOMAIN\\operator", CancellationToken.None);
            var signer = new string('E', 64);
            var entry = await allowlist.AddAsync(signer, [".msu"], @"DOMAIN\\administrator", CancellationToken.None);
            var racingAllowlist = new RevokingAllowlistRepository(allowlist, entry.Id);
            var verifier = new StubSignatureVerifier(new PackageSignatureVerificationResult(
                true, true, "CatalogTrusted", "Trusted test signature", "CN=Trusted Publisher",
                new string('F', 40), signer, DateTimeOffset.UtcNow, true,
                "CN=Trusted Issuing CA", "01AB23CD",
                DateTimeOffset.UtcNow.AddYears(-1), DateTimeOffset.UtcNow.AddYears(1),
                "CatalogAuthenticode", 0,
                SignerCertificateChainJson: "[{\"CertificateSha256\":\"" + signer + "\"}]",
                SignerChainStatusJson: "[]",
                SignerCertificateChainTrusted: true));
            var service = new SqlitePackageSignatureVerificationService(
                database, Path.Combine(root, "packages"), packages, verifier, racingAllowlist, PackageSignerEvidenceTestSupport.CreateProtector());

            var outcome = await service.VerifyAsync(artifact.Id, @"DOMAIN\\administrator", CancellationToken.None);
            Assert.Equal("Rejected", outcome.SignatureStatus);
            Assert.NotEqual("Verified", (await packages.GetAsync(artifact.Id, CancellationToken.None))!.SignatureStatus);
        }
        finally { DeleteDirectory(root); }
    }

    [Fact]
    public async Task Unlisted_signer_is_rejected_and_never_promoted()
    {
        var root = Path.Combine(Path.GetTempPath(), "patchbolt-signature-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var database = Path.Combine(root, "patchbolt.db");
        try
        {
            SqliteSchemaInitializer.Initialize(database);
            var packages = new SqlitePackageArtifactRepository(database, Path.Combine(root, "packages"));
            var allowlist = new SqlitePublisherAllowlistRepository(database);
            var bytes = System.Text.Encoding.UTF8.GetBytes("unlisted package fixture");
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            using var content = new MemoryStream(bytes);
            var artifact = await packages.StoreAsync(content, "fixture.msu", hash,
                @"DOMAIN\operator", CancellationToken.None);

            var verifier = new StubSignatureVerifier(new PackageSignatureVerificationResult(
                true, true, "CatalogTrusted", "Trusted OS signature", "CN=Unlisted Publisher",
                new string('C', 40), new string('D', 64), DateTimeOffset.UtcNow, true,
                "CN=Trusted Issuing CA", "01AB23CD",
                DateTimeOffset.UtcNow.AddYears(-1), DateTimeOffset.UtcNow.AddYears(1),
                "CatalogAuthenticode", 0, null, ChainJson(new string('D', 64)), "[]", true));
            var service = new SqlitePackageSignatureVerificationService(
                database, Path.Combine(root, "packages"), packages, verifier, allowlist, PackageSignerEvidenceTestSupport.CreateProtector());

            var result = await service.VerifyAsync(artifact.Id, @"DOMAIN\administrator", CancellationToken.None);

            Assert.NotNull(result);
            Assert.Equal("Rejected", result!.SignatureStatus);
            Assert.True(result.OperatingSystemTrustValid);
            Assert.True(result.ArtifactBytesUnchanged);
            Assert.False(result.PublisherPolicyAccepted);
            Assert.Equal("Rejected", (await packages.GetAsync(artifact.Id, CancellationToken.None))!.SignatureStatus);
        }
        finally { DeleteDirectory(root); }
    }

    private sealed class RevokingAllowlistRepository(
        IPublisherAllowlistRepository inner, string entryId) : IPublisherAllowlistRepository
    {
        public async Task<IReadOnlyList<PublisherAllowlistRecord>> GetAllAsync(CancellationToken cancellationToken)
        {
            var snapshot = await inner.GetAllAsync(cancellationToken);
            await inner.RevokeAsync(entryId, @"DOMAIN\\administrator", cancellationToken);
            return snapshot;
        }

        public Task<PublisherAllowlistRecord> AddAsync(string thumbprint, IReadOnlyList<string> allowedExtensions,
            string actor, CancellationToken cancellationToken) =>
            inner.AddAsync(thumbprint, allowedExtensions, actor, cancellationToken);

        public Task<PublisherAllowlistRecord?> UpdateAsync(string id, string thumbprint,
            IReadOnlyList<string> allowedExtensions, string actor, CancellationToken cancellationToken) =>
            inner.UpdateAsync(id, thumbprint, allowedExtensions, actor, cancellationToken);

        public Task<PublisherAllowlistRecord?> RevokeAsync(string id, string actor, CancellationToken cancellationToken) =>
            inner.RevokeAsync(id, actor, cancellationToken);
    }

    private sealed class StubSignatureVerifier(PackageSignatureVerificationResult result) : IPackageSignatureVerifier
    {
        public Task<PackageSignatureVerificationResult> VerifyAsync(
            PackageSignatureVerificationRequest request, CancellationToken cancellationToken) =>
            Task.FromResult(result);
    }

    private static string ChainJson(string signerSha256) =>
        System.Text.Json.JsonSerializer.Serialize(new[] { new { CertificateSha256 = signerSha256 } });

    private static void DeleteDirectory(string path)
    {
        SqliteConnection.ClearAllPools();
        try { if (Directory.Exists(path)) Directory.Delete(path, recursive: true); }
        catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
