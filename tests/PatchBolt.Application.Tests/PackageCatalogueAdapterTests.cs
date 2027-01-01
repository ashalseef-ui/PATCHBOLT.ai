using System.Text;
using PatchBolt.Application;
using Xunit;

namespace PatchBolt.Application.Tests;

public sealed class PackageCatalogueAdapterTests
{
    private static readonly DateTimeOffset RetrievedUtc =
        DateTimeOffset.Parse("2026-12-20T14:30:00+00:00");

    [Fact]
    public void Reads_local_fixture_and_preserves_source_and_retrieval_timestamps()
    {
        var fixture = Path.Combine(AppContext.BaseDirectory, "Fixtures", "catalogue-sample.json");
        using var stream = File.OpenRead(fixture);
        var adapter = new JsonPackageCatalogueAdapter("sample-vendor");

        var entries = adapter.Read(stream, "file:///fixtures/catalogue-sample.json",
            RetrievedUtc, CancellationToken.None);

        var entry = Assert.Single(entries);
        Assert.Equal(DateTimeOffset.Parse("2026-12-01T09:15:00-05:00"), entry.SourcePublishedUtc);
        Assert.Equal(DateTimeOffset.Parse("2026-12-03T11:45:00+01:00"), entry.SourceUpdatedUtc);
        Assert.Equal(RetrievedUtc, entry.RetrievedUtc);
        Assert.Equal("sample-vendor", entry.Vendor);
        Assert.Equal(PackageCatalogueTrustState.Untrusted, entry.TrustState);
        Assert.False(entry.MayBecomePackageArtifact);
    }

    [Fact]
    public void Missing_source_timestamps_remain_missing_without_replacing_retrieval_time()
    {
        const string json = """
            {"schemaVersion":1,"entries":[
              {"id":"KB-2","name":"Sample update","version":"2.0","fileName":"sample2.msu",
               "sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
               "publisher":"Sample Publisher","operatingSystems":["Windows 11"]}
            ]}
            """;
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        var entry = Assert.Single(new JsonPackageCatalogueAdapter("vendor-two")
            .Read(stream, "https://vendor.example/catalogue.json", RetrievedUtc, CancellationToken.None));

        Assert.Null(entry.SourcePublishedUtc);
        Assert.Null(entry.SourceUpdatedUtc);
        Assert.Equal(RetrievedUtc, entry.RetrievedUtc);
        Assert.Equal(PackageCatalogueTrustState.Untrusted, entry.TrustState);
    }

    [Theory]
    [InlineData("bad sha")]
    [InlineData("aaaaaaaa")]
    public void Invalid_hash_fails_closed(string hash)
    {
        var json = ValidFeed(hash);
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));
        Assert.Throws<InvalidDataException>(() =>
            new JsonPackageCatalogueAdapter("vendor").Read(stream,
                "https://vendor.example/feed.json", RetrievedUtc, CancellationToken.None));
    }

    [Fact]
    public void Duplicate_source_ids_are_rejected()
    {
        const string entry = """
            {"id":"same","name":"Update","version":"1","fileName":"update.msu",
             "sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
             "publisher":"Publisher","operatingSystems":["Windows 11"]}
            """;
        var json = $"{{\"schemaVersion\":1,\"entries\":[{entry},{entry}]}}";
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(json));

        Assert.Throws<InvalidDataException>(() =>
            new JsonPackageCatalogueAdapter("vendor").Read(stream,
                "https://vendor.example/feed.json", RetrievedUtc, CancellationToken.None));
    }

    [Fact]
    public void Cancellation_is_honoured_during_read()
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes(ValidFeed(
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")));
        using var cancellation = new CancellationTokenSource();
        cancellation.Cancel();

        Assert.Throws<OperationCanceledException>(() =>
            new JsonPackageCatalogueAdapter("vendor").Read(stream,
                "https://vendor.example/feed.json", RetrievedUtc, cancellation.Token));
    }

    [Fact]
    public void Unsupported_source_schemes_are_rejected()
    {
        using var stream = new MemoryStream(Encoding.UTF8.GetBytes("{}"));
        Assert.Throws<ArgumentException>(() =>
            new JsonPackageCatalogueAdapter("vendor").Read(stream, "http://vendor.example/feed",
                RetrievedUtc, CancellationToken.None));
    }

    private static string ValidFeed(string hash) => $$"""
        {"schemaVersion":1,"entries":[
          {"id":"KB-1","name":"Update","version":"1.0","fileName":"update.msu",
           "sha256":"{{hash}}","publisher":"Publisher","operatingSystems":["Windows 11"]}
        ]}
        """;
}
