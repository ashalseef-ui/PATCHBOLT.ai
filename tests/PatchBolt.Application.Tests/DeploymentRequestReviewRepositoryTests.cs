using Microsoft.Data.Sqlite;
using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class DeploymentRequestReviewRepositoryTests
{
    [Fact]
    public async Task Administrator_review_is_persisted_and_immutable_without_changing_blocked_state()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-admin-review-{Guid.NewGuid():N}.db");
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

            var requests = new SqliteDeploymentRequestRepository(path);
            var request = await requests.CreateAsync(
                new DeploymentRequestInput(packageId, ["PC-001"], ["KB5070001"]),
                @"DOMAIN\operator", CancellationToken.None);
            Assert.Equal("Blocked", request.State);

            var reviews = new SqliteDeploymentRequestReviewRepository(path);
            var review = await reviews.AddAsync(request.Id,
                new DeploymentRequestReviewInput("NeedsEvidence", "Obtain authoritative OS/build applicability evidence.",
                    "Reassess after validated evidence is persisted."),
                @"DOMAIN\administrator", CancellationToken.None);

            Assert.Equal("NeedsEvidence", review.Outcome);
            Assert.Equal(@"DOMAIN\administrator", review.Actor);
            var history = await reviews.GetRecentAsync(request.Id, 10, CancellationToken.None);
            Assert.Equal(review, Assert.Single(history));

            var current = await requests.GetRecentAsync(10, CancellationToken.None);
            Assert.Equal("Blocked", Assert.Single(current).State);

            await using var verify = new SqliteConnection(new SqliteConnectionStringBuilder
            {
                DataSource = path, Mode = SqliteOpenMode.ReadWriteCreate, ForeignKeys = true
            }.ToString());
            await verify.OpenAsync();
            foreach (var sql in new[]
            {
                "UPDATE deployment_request_reviews SET message = 'tampered' WHERE id = $id;",
                "DELETE FROM deployment_request_reviews WHERE id = $id;"
            })
            {
                await using var mutation = verify.CreateCommand();
                mutation.CommandText = sql;
                mutation.Parameters.AddWithValue("$id", review.Id);
                await Assert.ThrowsAsync<SqliteException>(() => mutation.ExecuteNonQueryAsync());
            }

            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                requests.ApproveAsync(request.Id, @"DOMAIN\administrator", CancellationToken.None));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { if (File.Exists(path + suffix)) File.Delete(path + suffix); }
                catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public async Task Terminal_request_rejects_additional_review_entries()
    {
        var path = Path.Combine(Path.GetTempPath(), $"patchbolt-admin-review-terminal-{Guid.NewGuid():N}.db");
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
                    VALUES ($id, 'update.msu', $sha, 10, '.msu', 'sha256/bb/' || $sha,
                            'DOMAIN\operator', $now, 'Pending');
                    """;
                insert.Parameters.AddWithValue("$id", packageId);
                insert.Parameters.AddWithValue("$sha", new string('B', 64));
                insert.Parameters.AddWithValue("$now", DateTimeOffset.UtcNow.ToString("O"));
                await insert.ExecuteNonQueryAsync();
            }

            var requests = new SqliteDeploymentRequestRepository(path);
            var request = await requests.CreateAsync(
                new DeploymentRequestInput(packageId, ["PC-002"], ["KB5070002"]),
                @"DOMAIN\operator", CancellationToken.None);
            await requests.RejectAsync(request.Id, @"DOMAIN\administrator", "Request rejected.",
                CancellationToken.None);

            var reviews = new SqliteDeploymentRequestReviewRepository(path);
            await Assert.ThrowsAsync<InvalidOperationException>(() => reviews.AddAsync(request.Id,
                new DeploymentRequestReviewInput("ConfirmBlocked", "Still blocked.", null),
                @"DOMAIN\administrator", CancellationToken.None));
        }
        finally
        {
            SqliteConnection.ClearAllPools();
            foreach (var suffix in new[] { "", "-wal", "-shm" })
                try { if (File.Exists(path + suffix)) File.Delete(path + suffix); }
                catch (IOException) { } catch (UnauthorizedAccessException) { }
        }
    }

    [Fact]
    public void Review_validation_rejects_unsupported_outcomes_and_control_characters()
    {
        Assert.False(DeploymentRequestReviewRules.TryValidate(
            Guid.NewGuid().ToString("N"),
            new DeploymentRequestReviewInput("ApproveAnyway", "Proceed.", null),
            @"DOMAIN\administrator", out _));
        Assert.False(DeploymentRequestReviewRules.TryValidate(
            Guid.NewGuid().ToString("N"),
            new DeploymentRequestReviewInput("NeedsEvidence", "Bad\nmessage", null),
            @"DOMAIN\administrator", out _));
    }
}
