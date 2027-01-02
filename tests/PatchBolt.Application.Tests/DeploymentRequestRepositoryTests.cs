using Microsoft.Data.Sqlite;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class DeploymentRequestRepositoryTests
{
    [Fact]
    public async Task Request_fails_closed_and_administrator_rejection_is_audited()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-deployment-request-{Guid.NewGuid():N}.db");
        try
        {
            SqliteSchemaInitializer.Initialize(path);
            var packageId = Guid.NewGuid().ToString("N");
            await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, ForeignKeys = true
            }.ToString()))
            {
                await connection.OpenAsync();
                await using var insert = connection.CreateCommand();
                insert.CommandText = """
                    INSERT INTO package_artifacts
                        (id, file_name, sha256, size_bytes, package_extension, stored_relative_path,
                         imported_by, imported_utc, signature_status)
                    VALUES ($id, 'update.msu', $sha, 10, '.msu', 'sha256/aa/' || $sha,
                            'DOMAIN\operator', $now, 'Pending');
                    """;
                insert.Parameters.AddWithValue("$id", packageId);
                insert.Parameters.AddWithValue("$sha", new string('A', 64));
                insert.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToString("O"));
                await insert.ExecuteNonQueryAsync();
            }

            var activeJobId = Guid.NewGuid().ToString("N");
            await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, ForeignKeys = true
            }.ToString()))
            {
                await connection.OpenAsync();
                await using var job = connection.CreateCommand();
                job.CommandText = """
                    INSERT INTO manual_jobs
                        (id, job_type, state, requested_by, created_utc, correlation_id, outcome)
                    VALUES ($id, 'OnlineScan', 'Queued', 'DOMAIN\\operator', $now, $correlation, '');
                    INSERT INTO manual_job_targets
                        (job_id, hostname, ad_object_guid, state, created_utc)
                    VALUES ($id, 'PC-001', '11111111-1111-1111-1111-111111111111', 'Queued', $now);
                    """;
                job.Parameters.AddWithValue("$id", activeJobId);
                job.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToString("O"));
                job.Parameters.AddWithValue("$correlation", Guid.NewGuid().ToString("D"));
                await job.ExecuteNonQueryAsync();
            }

            var repository = new SqliteDeploymentRequestRepository(path);
            var request = await repository.CreateAsync(
                new DeploymentRequestInput(packageId, ["PC-001"], ["KB5070001"]),
                @"DOMAIN\operator", CancellationToken.None);

            Assert.Equal("Blocked", request.State);
            Assert.Contains("PackageNotVerified", request.Blockers);
            Assert.Contains("AuthoritativePackageSignerBindingUnavailable", request.Blockers);
            Assert.Contains("TrustedPackageOsBuildApplicabilityUnavailable", request.Blockers);
            Assert.Contains("PersistedSuccessfulPilotEvidenceUnavailable", request.Blockers);
            Assert.Contains("FreshVerifiedScanMissing:PC-001", request.Blockers);
            Assert.Contains("EndpointIdentityUnverified:PC-001", request.Blockers);
            Assert.Contains("CurrentEndpointCapacityPowerAndServicingEvidenceUnavailable:PC-001", request.Blockers);
            Assert.Contains("ActiveJobConflict:PC-001", request.Blockers);

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                repository.ApproveAsync(request.Id, @"DOMAIN\approver", CancellationToken.None));

            var rejected = await repository.RejectAsync(
                request.Id, @"DOMAIN\administrator", "Evidence is incomplete.", CancellationToken.None);
            Assert.NotNull(rejected);
            Assert.Equal("Rejected", rejected!.State);
            Assert.Equal(@"DOMAIN\administrator", rejected.ReviewedBy);

            await using var audit = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadOnly
            }.ToString());
            await audit.OpenAsync();
            await using var query = audit.CreateCommand();
            query.CommandText = """
                SELECT COUNT(*) FROM audit_events
                WHERE actor = $actor AND action = 'Deployment request rejected';
                """;
            query.Parameters.AddWithValue("$actor", @"DOMAIN\administrator");
            Assert.Equal(1L, (long)(await query.ExecuteScalarAsync())!);
        }
        finally
        {
            using var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate
            }.ToString());
            SqliteConnection.ClearPool(connection);
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { if (File.Exists(path + suffix)) File.Delete(path + suffix); }
                catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task Request_persistence_rechecks_exact_package_bytes_after_signer_validation()
    {
        var root = Path.Combine(Path.GetTempPath(), $"patchbolt-deployment-request-{Guid.NewGuid():N}");
        Directory.CreateDirectory(root);
        var database = Path.Combine(root, "patchbolt.db");
        var packageDirectory = Path.Combine(root, "packages");
        try
        {
            SqliteSchemaInitializer.Initialize(database);
            var packages = new SqlitePackageArtifactRepository(database, packageDirectory);
            var allowlist = new SqlitePublisherAllowlistRepository(database);
            var originalBytes = System.Text.Encoding.UTF8.GetBytes("same-size-package-fixture");
            var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(originalBytes));
            using var packageStream = new MemoryStream(originalBytes);
            var artifact = await packages.StoreAsync(
                packageStream, "update.msu", hash, @"DOMAIN\operator", CancellationToken.None);

            var signerSha256 = new string('B', 64);
            await allowlist.AddAsync(signerSha256, [".msu"], @"DOMAIN\administrator", CancellationToken.None);
            var verifier = new FixedPackageSignatureVerifier(new PackageSignatureVerificationResult(
                true, true, "CatalogTrusted", "Trusted catalog fixture", "CN=PatchBolt Test Publisher",
                new string('A', 40), signerSha256, DateTimeOffset.UtcNow, true,
                "CN=PatchBolt Test Issuing CA", "01AB23CD",
                DateTimeOffset.UtcNow.AddYears(-1), DateTimeOffset.UtcNow.AddYears(1),
                "CatalogAuthenticode", 0, "CatalogTrusted",
                SignerCertificateChainJson: "[{\"CertificateSha256\":\"" + signerSha256 + "\"}]",
                SignerChainStatusJson: "[]",
                SignerCertificateChainTrusted: true));
            var verificationService = new SqlitePackageSignatureVerificationService(
                database, packageDirectory, packages, verifier, allowlist, PackageSignerEvidenceTestSupport.CreateProtector());
            var verified = await verificationService.VerifyAsync(
                artifact.Id, @"DOMAIN\administrator", CancellationToken.None);
            Assert.NotNull(verified);
            Assert.Equal("Verified", verified!.SignatureStatus);

            string evidenceDigest;
            await using (var connection = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = database, Mode = SqliteOpenMode.ReadOnly
            }.ToString()))
            {
                await connection.OpenAsync();
                await using var command = connection.CreateCommand();
                command.CommandText = "SELECT evidence_digest_sha256 FROM package_signer_evidence WHERE artifact_id = $id;";
                command.Parameters.AddWithValue("$id", artifact.Id);
                evidenceDigest = (string)(await command.ExecuteScalarAsync())!;
            }

            // Simulate a same-size replacement immediately after fresh signer validation returns
            // but before request persistence acquires its read-only artifact lease.
            var storedPath = Path.Combine(packageDirectory, artifact.StoredRelativePath);
            var replacementBytes = originalBytes.ToArray();
            replacementBytes[0] ^= 0x20;

            var acceptedSnapshot = new PackageSignerEvidenceValidationResult(
                true, "AuthoritativeSignerEvidenceRevalidated", "Test snapshot only.",
                signerSha256, DateTimeOffset.UtcNow, artifact.Sha256, artifact.SizeBytes, evidenceDigest);
            var repository = new SqliteDeploymentRequestRepository(
                database, new ReplacingSignerEvidenceValidator(storedPath, replacementBytes, acceptedSnapshot), packageDirectory);

            var request = await repository.CreateAsync(
                new DeploymentRequestInput(artifact.Id, ["PC-001"], ["KB5070001"]),
                @"DOMAIN\operator", CancellationToken.None);

            Assert.Equal("Blocked", request.State);
            Assert.Contains("AuthoritativePackageSignerBindingUnavailable", request.Blockers);
            Assert.Contains("PackageSignerEvidenceUnavailable:SignerEvidenceChangedBeforeRequestPersistence", request.Blockers);
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            try { if (Directory.Exists(root)) Directory.Delete(root, recursive: true); }
            catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    private sealed class ReplacingSignerEvidenceValidator(
        string path,
        byte[] replacementBytes,
        PackageSignerEvidenceValidationResult result) : IPackageSignerEvidenceValidator
    {
        public async Task<PackageSignerEvidenceValidationResult> ValidateAsync(
            string artifactId, string actor, CancellationToken cancellationToken)
        {
            await File.WriteAllBytesAsync(path, replacementBytes, cancellationToken);
            return result;
        }
    }

    private sealed class FixedPackageSignatureVerifier(PackageSignatureVerificationResult result)
        : IPackageSignatureVerifier
    {
        public Task<PackageSignatureVerificationResult> VerifyAsync(
            PackageSignatureVerificationRequest request, CancellationToken cancellationToken) =>
            Task.FromResult(result);
    }

    private sealed class FixedSignerEvidenceValidator(PackageSignerEvidenceValidationResult result)
        : IPackageSignerEvidenceValidator
    {
        public Task<PackageSignerEvidenceValidationResult> ValidateAsync(
            string artifactId, string actor, CancellationToken cancellationToken) =>
            Task.FromResult(result);
    }

    [Fact]
    public void Request_validation_rejects_duplicate_targets_and_updates()
    {
        var input = new DeploymentRequestInput(Guid.NewGuid().ToString("N"),
            ["PC-001", "pc-001"], ["KB5070001"]);
        Assert.False(DeploymentRequestRules.TryValidate(input, @"DOMAIN\operator", out _));
        input = input with { Targets = ["PC-001"], Updates = ["KB5070001", "kb5070001"] };
        Assert.False(DeploymentRequestRules.TryValidate(input, @"DOMAIN\operator", out _));
    }
}
