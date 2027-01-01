using PatchBolt.Application;
using PatchBolt.Infrastructure;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class PublisherAllowlistRepositoryTests
{
    [Fact]
    public async Task Add_update_and_revoke_are_persisted_and_audited()
    {
        var database = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".db");
        var repository = new SqlitePublisherAllowlistRepository(database);
        var thumbprint = new string('A', 40);

        var added = await repository.AddAsync(thumbprint, [".exe", ".msi"], "DOMAIN\\admin",
            CancellationToken.None);
        Assert.Equal(thumbprint, added.Thumbprint);
        Assert.Null(added.RevokedUtc);

        var updated = await repository.UpdateAsync(added.Id, new string('B', 64), [".cab"], "DOMAIN\\admin2",
            CancellationToken.None);
        Assert.NotNull(updated);
        Assert.Equal(new string('B', 64), updated!.Thumbprint);
        Assert.Equal(new[] { ".cab" }, updated.AllowedExtensions);

        var revoked = await repository.RevokeAsync(added.Id, "DOMAIN\\admin2", CancellationToken.None);
        Assert.NotNull(revoked);
        Assert.NotNull(revoked!.RevokedUtc);
        Assert.Null(await repository.UpdateAsync(added.Id, thumbprint, [".exe"], "DOMAIN\\admin",
            CancellationToken.None));

        var all = await repository.GetAllAsync(CancellationToken.None);
        Assert.Single(all);
        Assert.NotNull(all[0].RevokedUtc);
        var audit = new SqliteAuditReadRepository(database);
        var events = await audit.GetRecentAsync(10, null, null, CancellationToken.None);
        Assert.Contains(events, x => x.Action == "Publisher allowlist entry added");
        Assert.Contains(events, x => x.Action == "Publisher allowlist entry updated");
        Assert.Contains(events, x => x.Action == "Publisher allowlist entry revoked");
    }

    [Fact]
    public async Task Duplicate_active_thumbprint_is_rejected_but_can_be_readded_after_revocation()
    {
        var database = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".db");
        var repository = new SqlitePublisherAllowlistRepository(database);
        var thumbprint = new string('C', 40);
        var added = await repository.AddAsync(thumbprint, [".msi"], "DOMAIN\\admin", CancellationToken.None);
        await Assert.ThrowsAsync<InvalidOperationException>(() =>
            repository.AddAsync(thumbprint.ToLowerInvariant(), [".msi"], "DOMAIN\\admin", CancellationToken.None));
        await repository.RevokeAsync(added.Id, "DOMAIN\\admin", CancellationToken.None);
        var replacement = await repository.AddAsync(thumbprint, [".exe"], "DOMAIN\\admin", CancellationToken.None);
        Assert.NotEqual(added.Id, replacement.Id);
    }

    [Theory]
    [InlineData("not-a-thumbprint")]
    [InlineData("")]
    public async Task Invalid_thumbprints_are_rejected(string thumbprint)
    {
        var database = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".db");
        var repository = new SqlitePublisherAllowlistRepository(database);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            repository.AddAsync(thumbprint, [".exe"], "DOMAIN\\admin", CancellationToken.None));
    }

    [Fact]
    public void Extension_validation_is_explicit_and_rejects_duplicates()
    {
        Assert.Null(PublisherAllowlistRules.NormalizeExtensions([".exe", ".*"]));
        Assert.Null(PublisherAllowlistRules.NormalizeExtensions([".exe", ".EXE"]));
        Assert.Equal(new[] { ".cab", ".exe" },
            PublisherAllowlistRules.NormalizeExtensions([".EXE", ".cab"]));
    }
    [Fact]
    public void Publisher_allowlist_and_package_artifact_rules_share_the_same_supported_extensions()
    {
        var extensions = new[] { ".exe", ".msi", ".msp", ".cab", ".msu" };

        Assert.Equal(extensions.OrderBy(x => x, StringComparer.Ordinal),
            PublisherAllowlistRules.NormalizeExtensions(extensions));

        foreach (var extension in extensions)
            Assert.True(PackageArtifactRules.IsSupportedFileName("update" + extension));

        Assert.Null(PublisherAllowlistRules.NormalizeExtensions([".zip"]));
        Assert.False(PackageArtifactRules.IsSupportedFileName("update.zip"));
    }

}
