using NewGenPeerBlock.Core.Lists;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Tests;

public class IPv6Tests
{
    private static UInt128 Ip(string text) => IPv6.TryParse(text, out var ip) ? ip : throw new FormatException(text);
    private static Ip6Range R(string text) => Ip6Range.TryParse(text, out var r) ? r : throw new FormatException(text);

    [Theory]
    [InlineData("2001:db8::1", true)]
    [InlineData("::1", true)]
    [InlineData("1.2.3.4", false)]
    [InlineData("fe80::1%12", false)]
    [InlineData("2001:db8::g", false)]
    public void Parse(string text, bool ok) => Assert.Equal(ok, IPv6.TryParse(text, out _));

    [Fact]
    public void Format_roundtrip_and_cidr()
    {
        Assert.Equal("2001:db8::1", IPv6.Format(Ip("2001:0db8:0000::0001")));
        var r = R("2001:db8::/32");
        Assert.Equal(Ip("2001:db8::"), r.Start);
        Assert.Equal(Ip("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"), r.End);
        Assert.Equal(new Ip6Range(UInt128.Zero, UInt128.MaxValue), R("::/0"));
    }

    [Fact]
    public void V4_mapped_address_becomes_ipv4()
    {
        Assert.True(NetAddress.TryParse("::ffff:1.2.3.4", out var a));
        Assert.False(a.IsV6);
        Assert.Equal("1.2.3.4:80", a.WithPort(80));
        Assert.True(NetAddress.TryParse("[2001:db8::1]", out var b));
        Assert.Equal("[2001:db8::1]:443", b.WithPort(443));
    }

    [Fact]
    public void RangeSet6_merges_searches_and_subtracts()
    {
        var set = RangeSet6.Build([R("2001:db8::/33"), R("2001:db8:8000::/33"), R("2a00::1")]);
        Assert.Equal(2, set.Count); // les deux /33 se touchent : un seul /32
        Assert.True(set.Contains(Ip("2001:db8:ffff::1")));
        Assert.False(set.Contains(Ip("2001:db9::")));

        var rest = set.Subtract(RangeSet6.Build([R("2001:db8:1::/48")]));
        Assert.False(rest.Contains(Ip("2001:db8:1::5")));
        Assert.True(rest.Contains(Ip("2001:db8:2::5")));
    }

    [Fact]
    public void Edge_of_the_address_space_does_not_overflow()
    {
        var all = RangeSet6.Build([R("::/0"), R("ffff::/16")]);
        Assert.Equal(1, all.Count);
        var top = all.Subtract(RangeSet6.Build([R("8000::/1")]));
        Assert.Equal(R("::/1"), Assert.Single(top.Ranges));
        Assert.Empty(all.Subtract(all).Ranges);

        var both = RangeSet6.AtLeast([all, RangeSet6.Build([R("ffff::/16")])], 2);
        Assert.Equal(R("ffff::/16"), Assert.Single(both.Ranges));
    }

    [Fact]
    public void Parser_reads_ipv6_and_dshield_ranges()
    {
        Assert.True(IpListParser.TryParseLine("2001:db8::/32 ; SBL123", out var v6));
        Assert.True(v6.IsV6);
        Assert.Equal(R("2001:db8::/32"), v6.Range6);

        Assert.True(IpListParser.TryParseLine("45.148.10.0\t45.148.10.255\t24\t1234\tNom", out var dshield));
        Assert.Equal(new IpRange(0x2D940A00, 0x2D940AFF), dshield.Range);

        Assert.True(IpListParser.TryParseLine("1.2.3.4\t7", out var ipsum)); // IPsum : le 2e champ reste un score
        Assert.Equal(7, ipsum.Score);
    }

    [Fact]
    public void Database_matches_v6_and_whitelist_protects_link_local()
    {
        var source = new BlocklistSource { Id = "x", Name = "X", Url = "", Category = "", Enabled = true };
        var snapshot = BlocklistCollector.Parse(source, new StringReader("1.2.3.4\n2001:db8::/32\nfe80::/10\n"), null);
        Assert.Equal(1, snapshot.Ranges.Count);
        Assert.Equal(2, snapshot.Ranges6.Count);

        var db = new ThreatDatabase([snapshot]);
        Assert.True(NetAddress.TryParse("2001:db8::5", out var listed));
        Assert.Single(db.Match(listed));

        var white = Whitelist.Build(["2001:db8:1::/48"]);
        var blocked = db.BuildBlocklist(1, white);
        Assert.False(blocked.V6.Contains(Ip("fe80::1")));        // lien local : jamais bloqué
        Assert.False(blocked.V6.Contains(Ip("2001:db8:1::1")));  // exception de l'utilisateur
        Assert.True(blocked.V6.Contains(Ip("2001:db8:2::1")));
    }
}
