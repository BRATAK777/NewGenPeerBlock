using System.IO.Compression;
using System.Text;
using NewGenPeerBlock.Core.Lists;

namespace NewGenPeerBlock.Tests;

/// <summary>Le cache initial : les listes livrées avec le logiciel, lues sans réseau au premier lancement.</summary>
public sealed class SeedCacheTests : IDisposable
{
    private readonly string _dir = Directory.CreateTempSubdirectory("ngpb-seed-").FullName;
    private string Cache => Path.Combine(_dir, "cache");
    private string Seed => Path.Combine(_dir, "seed");

    private static BlocklistSource Source(string id, ListKind kind = ListKind.Block) =>
        new() { Id = id, Name = id, Url = "https://exemple.invalid/" + id, Category = "", Kind = kind, Enabled = true };

    private void WriteSeed(string id, string text, DateTime? date = null)
    {
        Directory.CreateDirectory(Seed);
        using (var file = File.Create(Path.Combine(Seed, id + ".txt.gz")))
        using (var gzip = new GZipStream(file, CompressionLevel.Fastest))
            gzip.Write(Encoding.UTF8.GetBytes(text));
        if (date is { } d)
            File.AppendAllText(Path.Combine(Seed, BlocklistCollector.SeedDatesFile), $"{id}\t{d.ToUniversalTime():o}\n");
    }

    [Fact]
    public void Missing_list_comes_from_the_seed_with_its_build_date()
    {
        var built = new DateTime(2026, 12, 1, 10, 30, 0, DateTimeKind.Local);
        WriteSeed("ipsum", "1.2.3.4\n5.6.7.0/24\n", built);
        using var collector = new BlocklistCollector(Cache, Seed);

        var snapshot = collector.LoadFromCache(Source("ipsum"));

        Assert.NotNull(snapshot);
        Assert.Equal(257UL, snapshot.Ranges.AddressCount);
        Assert.Equal(built, snapshot.LastUpdated);                 // sera mise à jour comme une liste vieille de ce jour-là
        Assert.True(collector.IsCached(Source("ipsum")));          // copiée dans le cache : plus besoin du seed ensuite
    }

    [Fact]
    public void Domain_list_comes_from_the_seed()
    {
        WriteSeed("phishing", "0.0.0.0 evil.example\nbad.example\n");
        using var collector = new BlocklistCollector(Cache, Seed);

        var snapshot = collector.LoadDomainsFromCache(Source("phishing", ListKind.Domains));

        Assert.NotNull(snapshot);
        Assert.Equal(2, snapshot.Domains.Count);
    }

    [Fact]
    public void Existing_cache_wins_over_the_seed()
    {
        WriteSeed("feodo", "1.1.1.1\n2.2.2.2\n3.3.3.3\n");
        Directory.CreateDirectory(Cache);
        File.WriteAllText(Path.Combine(Cache, "feodo.txt"), "9.9.9.9\n"); // téléchargée plus récemment sur ce PC
        using var collector = new BlocklistCollector(Cache, Seed);

        Assert.Equal(1UL, collector.LoadFromCache(Source("feodo"))!.Ranges.AddressCount);
    }

    [Fact]
    public void No_seed_and_no_cache_means_not_available()
    {
        using var collector = new BlocklistCollector(Cache, Seed);
        Assert.False(collector.HasLocalCopy(Source("absent")));
        Assert.Null(collector.LoadFromCache(Source("absent")));
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);
}
