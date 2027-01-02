using System.Security.Cryptography;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class PackageSignerEvidenceValidatorTests
{
    [Fact]
    public async Task Fresh_matching_signer_and_exact_artifact_are_accepted()
    {
        var fixture = await CreateVerifiedFixtureAsync();
        try
        {
            var validator = new SqlitePackageSignerEvidenceValidator(
                fixture.Database, fixture.PackageDirectory, fixture.Packages,
                new StubSignatureVerifier(fixture.VerifiedResult), fixture.Allowlist, PackageSignerEvidenceTestSupport.CreateProtector());

            var result = await validator.ValidateAsync(fixture.Artifact.Id, @"DOMAIN\administrator", CancellationToken.None);

            Assert.True(result.Accepted);
            Assert.Equal("AuthoritativeSignerEvidenceRevalidated", result.Code);
            Assert.Equal(fixture.SignerSha256, result.SignerThumbprintSha256);
        }
        finally { DeleteDirectory(fixture.Root); }
    }

    [Fact]
    public async Task Artifact_replacement_is_rejected_before_signer_evidence_is_trusted()
    {
        var fixture = await CreateVerifiedFixtureAsync();
        try
        {
            var path = Path.Combine(fixture.PackageDirectory, fixture.Artifact.StoredRelativePath);
            await File.WriteAllTextAsync(path, "replaced package bytes");
            var validator = new SqlitePackageSignerEvidenceValidator(
                fixture.Database, fixture.PackageDirectory, fixture.Packages,
                new StubSignatureVerifier(fixture.VerifiedResult), fixture.Allowlist, PackageSignerEvidenceTestSupport.CreateProtector());

            var result = await validator.ValidateAsync(fixture.Artifact.Id, @"DOMAIN\administrator", CancellationToken.None);

            Assert.False(result.Accepted);
            Assert.Equal("ArtifactIntegrityFailed", result.Code);
        }
        finally { DeleteDirectory(fixture.Root); }
    }

    [Fact]
    public async Task Freshly_verified_different_signer_is_rejected()
    {
        var fixture = await CreateVerifiedFixtureAsync();
        try
        {
            var changedSigner = new string('C', 64);
            var differentSigner = fixture.VerifiedResult with
            {
                SignerThumbprintSha256 = changedSigner,
                SignerCertificateChainJson = ChainJson(changedSigner)
            };
            var validator = new SqlitePackageSignerEvidenceValidator(
                fixture.Database, fixture.PackageDirectory, fixture.Packages,
                new StubSignatureVerifier(differentSigner), fixture.Allowlist, PackageSignerEvidenceTestSupport.CreateProtector());

            var result = await validator.ValidateAsync(fixture.Artifact.Id, @"DOMAIN\administrator", CancellationToken.None);

            Assert.False(result.Accepted);
            Assert.Equal("PersistedSignerEvidenceMismatch", result.Code);
        }
        finally { DeleteDirectory(fixture.Root); }
    }


    [Fact]
    public async Task Freshly_verified_different_certificate_chain_is_rejected()
    {
        var fixture = await CreateVerifiedFixtureAsync();
        try
        {
            var changedChain = System.Text.Json.JsonSerializer.Serialize(new[]
            {
                new { CertificateSha256 = fixture.SignerSha256 },
                new { CertificateSha256 = new string('C', 64) }
            });
            var differentChain = fixture.VerifiedResult with
            {
                SignerCertificateChainJson = changedChain
            };
            var validator = new SqlitePackageSignerEvidenceValidator(
                fixture.Database, fixture.PackageDirectory, fixture.Packages,
                new StubSignatureVerifier(differentChain), fixture.Allowlist, PackageSignerEvidenceTestSupport.CreateProtector());

            var result = await validator.ValidateAsync(
                fixture.Artifact.Id, @"DOMAIN\administrator", CancellationToken.None);

            Assert.False(result.Accepted);
            Assert.Equal("PersistedSignerCertificateEvidenceMismatch", result.Code);
        }
        finally { DeleteDirectory(fixture.Root); }
    }

    [Fact]
    public async Task Fresh_windows_trust_result_must_match_authenticated_persisted_evidence()
    {
        var fixture = await CreateVerifiedFixtureAsync();
        try
        {
            var changedTrustResult = fixture.VerifiedResult with
            {
                WindowsTrustResult = "DifferentTrustProviderResult"
            };
            var validator = new SqlitePackageSignerEvidenceValidator(
                fixture.Database, fixture.PackageDirectory, fixture.Packages,
                new StubSignatureVerifier(changedTrustResult), fixture.Allowlist, PackageSignerEvidenceTestSupport.CreateProtector());

            var result = await validator.ValidateAsync(
                fixture.Artifact.Id, @"DOMAIN\administrator", CancellationToken.None);

            Assert.False(result.Accepted);
            Assert.Equal("PersistedSignerCertificateEvidenceMismatch", result.Code);
        }
        finally { DeleteDirectory(fixture.Root); }
    }

    [Fact]
    public async Task Revoked_publisher_is_rejected_during_fresh_revalidation()
    {
        var fixture = await CreateVerifiedFixtureAsync();
        try
        {
            var entry = (await fixture.Allowlist.GetAllAsync(CancellationToken.None)).Single();
            await fixture.Allowlist.RevokeAsync(entry.Id, @"DOMAIN\administrator", CancellationToken.None);
            var validator = new SqlitePackageSignerEvidenceValidator(
                fixture.Database, fixture.PackageDirectory, fixture.Packages,
                new StubSignatureVerifier(fixture.VerifiedResult), fixture.Allowlist, PackageSignerEvidenceTestSupport.CreateProtector());

            var result = await validator.ValidateAsync(fixture.Artifact.Id, @"DOMAIN\administrator", CancellationToken.None);

            Assert.False(result.Accepted);
            Assert.Equal("PublisherAllowlistEmpty", result.Code);
        }
        finally { DeleteDirectory(fixture.Root); }
    }

    [Fact]
    public async Task Stale_windows_signature_result_is_rejected()
    {
        var fixture = await CreateVerifiedFixtureAsync();
        try
        {
            var staleResult = fixture.VerifiedResult with
            {
                CheckedUtc = DateTimeOffset.UtcNow.AddMinutes(-3)
            };
            var validator = new SqlitePackageSignerEvidenceValidator(
                fixture.Database, fixture.PackageDirectory, fixture.Packages,
                new StubSignatureVerifier(staleResult), fixture.Allowlist, PackageSignerEvidenceTestSupport.CreateProtector());

            var result = await validator.ValidateAsync(
                fixture.Artifact.Id, @"DOMAIN\administrator", CancellationToken.None);

            Assert.False(result.Accepted);
            Assert.Equal("SignerEvidenceStale", result.Code);
        }
        finally { DeleteDirectory(fixture.Root); }
    }

    [Fact]
    public async Task Signer_evidence_hmac_detects_database_row_tampering()
    {
        var fixture = await CreateVerifiedFixtureAsync();
        try
        {
            await using (var connection = new Microsoft.Data.Sqlite.SqliteConnection(
                new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder
                {
                    DataSource = fixture.Database,
                    Mode = Microsoft.Data.Sqlite.SqliteOpenMode.ReadWrite
                }.ToString()))
            {
                await connection.OpenAsync();
                await using var tamper = connection.CreateCommand();
                // Simulate a privileged database/schema editor who can bypass append-only triggers.
                tamper.CommandText = """
                    DROP TRIGGER trg_package_signer_evidence_no_update;
                    UPDATE package_signer_evidence
                    SET signer_subject = 'CN=Tampered Publisher'
                    WHERE artifact_id = $artifact;
                    """;
                tamper.Parameters.AddWithValue("$artifact", fixture.Artifact.Id);
                await tamper.ExecuteNonQueryAsync();
            }

            var validator = new SqlitePackageSignerEvidenceValidator(
                fixture.Database, fixture.PackageDirectory, fixture.Packages,
                new StubSignatureVerifier(fixture.VerifiedResult), fixture.Allowlist, PackageSignerEvidenceTestSupport.CreateProtector());
            var result = await validator.ValidateAsync(
                fixture.Artifact.Id, @"DOMAIN\administrator", CancellationToken.None);

            Assert.False(result.Accepted);
            Assert.Equal("PersistedSignerEvidenceHmacInvalid", result.Code);
        }
        finally { DeleteDirectory(fixture.Root); }
    }


    [Fact]
    public async Task Signer_evidence_hmac_detects_certificate_chain_tampering()
    {
        var fixture = await CreateVerifiedFixtureAsync();
        try
        {
            await using (var connection = new Microsoft.Data.Sqlite.SqliteConnection(
                new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder
                {
                    DataSource = fixture.Database,
                    Mode = Microsoft.Data.Sqlite.SqliteOpenMode.ReadWrite
                }.ToString()))
            {
                await connection.OpenAsync();
                await using var tamper = connection.CreateCommand();
                tamper.CommandText = """
                    DROP TRIGGER trg_package_signer_evidence_no_update;
                    UPDATE package_signer_evidence
                    SET signer_certificate_chain_json = $chain
                    WHERE artifact_id = $artifact;
                    """;
                tamper.Parameters.AddWithValue("$artifact", fixture.Artifact.Id);
                tamper.Parameters.AddWithValue("$chain", System.Text.Json.JsonSerializer.Serialize(new[]
                {
                    new { CertificateSha256 = fixture.SignerSha256 },
                    new { CertificateSha256 = new string('C', 64) }
                }));
                await tamper.ExecuteNonQueryAsync();
            }

            var validator = new SqlitePackageSignerEvidenceValidator(
                fixture.Database, fixture.PackageDirectory, fixture.Packages,
                new StubSignatureVerifier(fixture.VerifiedResult), fixture.Allowlist, PackageSignerEvidenceTestSupport.CreateProtector());
            var result = await validator.ValidateAsync(
                fixture.Artifact.Id, @"DOMAIN\administrator", CancellationToken.None);

            Assert.False(result.Accepted);
            Assert.Equal("PersistedSignerEvidenceHmacInvalid", result.Code);
        }
        finally { DeleteDirectory(fixture.Root); }
    }

    private static async Task<VerifiedFixture> CreateVerifiedFixtureAsync()
    {
        var root = Path.Combine(Path.GetTempPath(), "patchbolt-signer-evidence-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var database = Path.Combine(root, "patchbolt.db");
        var packageDirectory = Path.Combine(root, "packages");
        SqliteSchemaInitializer.Initialize(database);
        var packages = new SqlitePackageArtifactRepository(database, packageDirectory);
        var allowlist = new SqlitePublisherAllowlistRepository(database);
        var bytes = System.Text.Encoding.UTF8.GetBytes("exact signed package fixture");
        var hash = Convert.ToHexString(SHA256.HashData(bytes));
        using var stream = new MemoryStream(bytes);
        var artifact = await packages.StoreAsync(stream, "fixture.msu", hash,
            @"DOMAIN\operator", CancellationToken.None);
        var signer = new string('B', 64);
        await allowlist.AddAsync(signer, [".msu"], @"DOMAIN\administrator", CancellationToken.None);
        var verifiedResult = new PackageSignatureVerificationResult(
            true, true, "CatalogTrusted", "Trusted fixture signature", "CN=Trusted Publisher",
            new string('A', 40), signer, DateTimeOffset.UtcNow, true,
            "CN=Trusted Issuing CA", "01AB23CD",
            DateTimeOffset.UtcNow.AddYears(-1), DateTimeOffset.UtcNow.AddYears(1),
            "CatalogAuthenticode", 0, null, ChainJson(signer), "[]", true);
        var verification = new SqlitePackageSignatureVerificationService(
            database, packageDirectory, packages,
            new StubSignatureVerifier(verifiedResult), allowlist, PackageSignerEvidenceTestSupport.CreateProtector());
        var outcome = await verification.VerifyAsync(
            artifact.Id, @"DOMAIN\administrator", CancellationToken.None);
        Assert.NotNull(outcome);
        Assert.Equal("Verified", outcome!.SignatureStatus);
        return new VerifiedFixture(root, database, packageDirectory, packages, allowlist,
            artifact, signer, verifiedResult);
    }

    private static string ChainJson(string signerSha256) =>
        System.Text.Json.JsonSerializer.Serialize(new[] { new { CertificateSha256 = signerSha256 } });

    private sealed record VerifiedFixture(
        string Root,
        string Database,
        string PackageDirectory,
        SqlitePackageArtifactRepository Packages,
        SqlitePublisherAllowlistRepository Allowlist,
        PackageArtifact Artifact,
        string SignerSha256,
        PackageSignatureVerificationResult VerifiedResult);

    private sealed class StubSignatureVerifier(PackageSignatureVerificationResult result) : IPackageSignatureVerifier
    {
        public Task<PackageSignatureVerificationResult> VerifyAsync(
            PackageSignatureVerificationRequest request, CancellationToken cancellationToken) =>
            Task.FromResult(result);
    }

    private static void DeleteDirectory(string path)
    {
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        try { if (Directory.Exists(path)) Directory.Delete(path, recursive: true); }
        catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
