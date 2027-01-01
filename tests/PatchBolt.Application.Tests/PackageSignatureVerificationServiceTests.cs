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
                signerSha1, signerSha256, DateTimeOffset.UtcNow));
            var service = new SqlitePackageSignatureVerificationService(
                database, Path.Combine(root, "packages"), packages, verifier, allowlist);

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
                new string('C', 40), new string('D', 64), DateTimeOffset.UtcNow));
            var service = new SqlitePackageSignatureVerificationService(
                database, Path.Combine(root, "packages"), packages, verifier, allowlist);

            var result = await service.VerifyAsync(artifact.Id, @"DOMAIN\administrator", CancellationToken.None);

            Assert.NotNull(result);
            Assert.Equal("Rejected", result!.SignatureStatus);
            Assert.True(result.OperatingSystemTrustValid);
            Assert.True(result.ArtifactBytesUnchanged);
            Assert.False(result.PublisherPolicyAccepted);
            Assert.Equal("Pending", (await packages.GetAsync(artifact.Id, CancellationToken.None))!.SignatureStatus is "Verified" ? "Verified" : "Pending");
        }
        finally { DeleteDirectory(root); }
    }

    private sealed class StubSignatureVerifier(PackageSignatureVerificationResult result) : IPackageSignatureVerifier
    {
        public Task<PackageSignatureVerificationResult> VerifyAsync(
            PackageSignatureVerificationRequest request, CancellationToken cancellationToken) =>
            Task.FromResult(result);
    }

    private static void DeleteDirectory(string path)
    {
        SqliteConnection.ClearAllPools();
        try { if (Directory.Exists(path)) Directory.Delete(path, recursive: true); }
        catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}
