using NewGenPeerBlock.Core.Lists;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Tests;

public class LiveSourcesTests
{
    [Fact]
    public void Json_lists_become_one_network_per_line()
    {
        const string ripeStat = """
            {"data": {"prefixes": [{"prefix": "157.240.0.0/16", "timelines": []},
                                   {"prefix": "2a03:2880::/32"}], "resource": "AS32934"}}
            """;
        Assert.Equal("157.240.0.0/16\n2a03:2880::/32", BlocklistCollector.ToListText(ripeStat));

        const string aws = """{"prefixes":[{"ip_prefix":"3.5.140.0/22","region":"ap-northeast-2"}],"ipv6_prefixes":[{"ipv6_prefix":"2600:1f14::/35"}]}""";
        var snapshot = BlocklistCollector.Parse(Source(), new StringReader(BlocklistCollector.ToListText(aws)), null);
        Assert.Equal(1, snapshot.Ranges.Count);
        Assert.Equal(1, snapshot.Ranges6.Count);

        Assert.Equal("1.2.3.4\n", BlocklistCollector.ToListText("1.2.3.4\n")); // texte ordinaire : inchangé
    }

    [Theory]
    [InlineData("AS32934", 32934)]
    [InlineData(" as 714 ", 714)]
    [InlineData("13335", 13335)]
    public void Reads_as_numbers(string text, int expected)
    {
        Assert.True(OrganizationSources.TryParseAsn(text, out int asn));
        Assert.Equal(expected, asn);
    }

    [Theory]
    [InlineData("https://exemple.org/liste.txt")]
    [InlineData("AS")]
    [InlineData("AS-1")]
    public void Rejects_non_as_numbers(string text) => Assert.False(OrganizationSources.TryParseAsn(text, out _));

    [Fact]
    public void Europe_has_one_source_per_country_with_ipv6()
    {
        var geo = GeoSources.Create();
        Assert.Equal(52, geo.Count);
        Assert.Equal(geo.Count, geo.Select(g => g.Id).Distinct().Count());
        var france = Assert.Single(geo, g => g.Id == "geo-fr");
        Assert.Equal("France", france.Name);
        Assert.Contains("ipv6", Assert.Single(france.ExtraUrls));
        Assert.All(geo, g => Assert.False(g.EnabledByDefault));
    }

    [Fact]
    public void Isps_group_all_their_as_numbers()
    {
        var isps = IspSources.Create();
        Assert.Equal(isps.Count, isps.Select(i => i.Id).Distinct().Count());
        Assert.All(isps, i => Assert.False(i.EnabledByDefault));
        Assert.Equal(4, isps.Count(i => i.Category == IspSources.FrenchCategory));

        var free = Assert.Single(isps, i => i.Id == "isp-free");
        Assert.Equal("Free · AS12322", free.Name);
        Assert.Equal([OrganizationSources.RipeStatUrl(12322)], free.AllUrls);

        var charter = Assert.Single(isps, i => i.Id == "isp-charter");
        Assert.Equal(7, charter.AllUrls.Count());           // Charter + 5 AS de l'ex-Time Warner Cable + Bright House
        Assert.Contains("AS10796", charter.Description);
        Assert.Contains("Time Warner", charter.Description);
    }

    [Fact]
    public void Safeguard_warns_about_dns_and_huge_lists()
    {
        Assert.True(IpRange.TryParse("8.0.0.0/7", out var big)); // 33 millions d'adresses, dont 8.8.8.8
        var toBlock = new IpSet(RangeSet.Build([big]), RangeSet6.Empty);
        Assert.True(NetAddress.TryParse("9.1.2.3", out var myDns));

        var warnings = BlockingSafeguard.Check(toBlock, [myDns]);
        var dns = Assert.Single(warnings);
        Assert.Contains("DNS Google 8.8.8.8", dns);
        Assert.Contains("ton serveur DNS 9.1.2.3", dns);

        Assert.True(IpRange.TryParse("0.0.0.0/2", out var quarter));
        Assert.Contains(BlockingSafeguard.Check(new IpSet(RangeSet.Build([quarter]), RangeSet6.Empty), []),
            w => w.Contains("25,0") || w.Contains("25.0"));

        Assert.Empty(BlockingSafeguard.Check(IpSet.Empty, []));
    }

    [Fact]
    public void Public_dns_servers_are_never_blocked()
    {
        // Comme dans la liste « Pornography » de Squidblacklist : un site mort qui pointe vers 1.1.1.1.
        Assert.True(IpRange.TryParse("1.1.1.0/24", out var range));
        var listed = new IpSet(RangeSet.Build([range]), RangeSet6.Empty);
        var blocked = listed.Subtract(Whitelist.Build([]));

        Assert.True(NetAddress.TryParse("1.1.1.1", out var cloudflare));
        Assert.True(NetAddress.TryParse("1.1.1.2", out var neighbour));
        Assert.False(blocked.Contains(cloudflare));
        Assert.True(blocked.Contains(neighbour)); // seule l'adresse du DNS est protégée, pas tout le bloc
        Assert.True(Whitelist.Reserved.Contains(NetAddress.TryParse("2606:4700:4700::1111", out var v6) ? v6 : default));
    }

    private static BlocklistSource Source() => new() { Id = "t", Name = "T", Url = "", Category = "", Enabled = true };
}
