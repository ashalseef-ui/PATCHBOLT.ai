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

            var concurrentDenials = await Task.WhenAll(
                Enumerable.Range(0, 2).Select(_ => Assert.ThrowsAsync<InvalidOperationException>(() =>
                    repository.ApproveAsync(request.Id, @"DOMAIN\approver", CancellationToken.None))));
            Assert.All(concurrentDenials, denial =>
                Assert.Contains("Applicability evidence revalidation failed", denial.Message, StringComparison.Ordinal));

            var reviewRepository = new SqliteDeploymentRequestReviewRepository(path);
            var review = await reviewRepository.AddAsync(request.Id,
                new DeploymentRequestReviewInput("NeedsEvidence",
                    "Applicability source provenance and exact package/update binding require administrator review.",
                    "Validate the source signing key and obtain a corrected signed evidence revision."),
                @"DOMAIN\administrator", CancellationToken.None);
            Assert.Equal("NeedsEvidence", review.Outcome);
            var stillBlocked = Assert.Single(await repository.GetRecentAsync(10, CancellationToken.None));
            Assert.Equal("Blocked", stillBlocked.State);
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                repository.ApproveAsync(request.Id, @"DOMAIN\approver", CancellationToken.None));

            await using (var deniedAudit = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadOnly
            }.ToString()))
            {
                await deniedAudit.OpenAsync();
                await using var deniedQuery = deniedAudit.CreateCommand();
                deniedQuery.CommandText = """
                    SELECT COUNT(*) FROM audit_events
                    WHERE actor = $actor AND action = 'Deployment request approval denied'
                      AND resource = $resource;
                    """;
                deniedQuery.Parameters.AddWithValue("$actor", @"DOMAIN\approver");
                deniedQuery.Parameters.AddWithValue("$resource", $"deployment-request:{request.Id}");
                Assert.Equal(3L, (long)(await deniedQuery.ExecuteScalarAsync())!);
            }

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
    public void Request_validation_rejects_duplicate_targets_and_updates()
    {
        var input = new DeploymentRequestInput(Guid.NewGuid().ToString("N"),
            ["PC-001", "pc-001"], ["KB5070001"]);
        Assert.False(DeploymentRequestRules.TryValidate(input, @"DOMAIN\operator", out _));
        input = input with { Targets = ["PC-001"], Updates = ["KB5070001", "kb5070001"] };
        Assert.False(DeploymentRequestRules.TryValidate(input, @"DOMAIN\operator", out _));
    }
}
