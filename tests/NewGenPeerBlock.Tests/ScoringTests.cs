using NewGenPeerBlock.Core.Lists;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Tests;

/// <summary>Le seuil compte les sources indépendantes, pas les listes.</summary>
public class ScoringTests
{
    private static readonly Dictionary<string, BlocklistSource> Defaults = DefaultSources.Create().ToDictionary(s => s.Id);

    private static SourceSnapshot Snap(BlocklistSource source, params string[] lines)
    {
        source.Enabled = true;
        return BlocklistCollector.Parse(source, new StringReader(string.Join('\n', lines)), null);
    }

    private static SourceSnapshot Snap(string defaultId, params string[] lines) => Snap(Defaults[defaultId], lines);

    private static NetAddress Ip(string text) => NetAddress.TryParse(text, out var a) ? a : throw new ArgumentException(text);

    /// <summary>
    /// 1.1.1.1 : DShield + les agrégats qui le reprennent → 1 seule source.
    /// 2.2.2.2 : DShield + CINS → 2 sources.
    /// 3.3.3.3 : IPsum seul + ipblocklist.fr (qui reprend IPsum) → 1 source.
    /// 4.4.4.4 : ipblocklist.fr seul → 1 source.
    /// </summary>
    private static ThreatDatabase Sample() => new(
    [
        Snap("dshield", "1.1.1.1", "2.2.2.2"),
        Snap("cins", "2.2.2.2"),
        Snap("ipsum", "1.1.1.1\t5", "3.3.3.3\t4"),
        Snap("firehol-level2", "1.1.1.1"),
        Snap("ipblocklist-fr-ip", "1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"),
    ]);

    [Theory]
    [InlineData("1.1.1.1", 4, 1)]
    [InlineData("2.2.2.2", 3, 2)]
    [InlineData("3.3.3.3", 2, 1)]
    [InlineData("4.4.4.4", 1, 1)]
    public void Aggregates_do_not_count_twice(string ip, int lists, int sources)
    {
        var matches = Sample().Match(Ip(ip));
        Assert.Equal(lists, matches.Count);
        Assert.Equal(sources, ThreatDatabase.IndependentSources(matches).Count);
    }

    [Fact]
    public void Same_family_counts_once()
    {
        var db = new ThreatDatabase([Snap("spamhaus-drop", "5.0.0.0/24"), Snap("spamhaus-dropv6", "5.0.0.0/24")]);
        Assert.Equal(["spamhaus"], ThreatDatabase.IndependentSources(db.Match(Ip("5.0.0.1"))));
        Assert.False(db.BuildBlocklist(2, IpSet.Empty).Contains(Ip("5.0.0.1")));
    }

    [Fact]
    public void Filters_are_blocked_whatever_the_threshold()
    {
        var france = GeoSources.Create().Single(g => g.Id == "geo-fr");
        var db = new ThreatDatabase([Snap(france, "2.0.0.0/12"), Snap("dshield", "9.9.9.0/24")]);

        var blocked = db.BuildBlocklist(3, IpSet.Empty);
        Assert.True(blocked.Contains(Ip("2.1.2.3")));     // pays coché : bloqué même avec un seuil de 3
        Assert.False(blocked.Contains(Ip("9.9.9.9")));    // une seule source de menace : sous le seuil
        Assert.True(ThreatDatabase.IsBlocked(db.Match(Ip("2.1.2.3")), 3));
        Assert.Empty(ThreatDatabase.IndependentSources(db.Match(Ip("2.1.2.3")))); // un filtre n'est pas un signalement
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public void Blocklist_agrees_with_the_check_ip_verdict(int threshold)
    {
        var db = Sample();
        var blocked = db.BuildBlocklist(threshold, IpSet.Empty);
        foreach (string ip in new[] { "1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5" })
            Assert.Equal(ThreatDatabase.IsBlocked(db.Match(Ip(ip)), threshold), blocked.Contains(Ip(ip)));
    }

    [Fact]
    public void Threshold_one_blocks_every_listed_address()
    {
        var db = Sample();
        var union = db.Snapshots.Aggregate(IpSet.Empty, (acc, s) => acc.Union(s.All));
        Assert.Equal(union.Count, db.BuildBlocklist(1, IpSet.Empty).Count);
    }

    [Fact]
    public void Includes_name_existing_families_without_cycles()
    {
        var sources = DefaultSources.Create();
        var families = sources.Select(s => s.FamilyKey).ToHashSet();
        var includes = sources.GroupBy(s => s.FamilyKey)
            .ToDictionary(g => g.Key, g => g.SelectMany(s => s.Includes).ToHashSet());

        foreach (var (family, included) in includes)
            foreach (string other in included)
            {
                Assert.Contains(other, families);
                Assert.NotEqual(family, other);
                Assert.DoesNotContain(family, includes[other]); // A reprend B et B reprend A : aucun ne compterait
            }
    }
}
