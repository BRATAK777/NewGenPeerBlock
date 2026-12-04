using NewGenPeerBlock.Core.Lists;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Tests;

public class RangeSetTests
{
    private static uint Ip(string s) => IPv4.TryParse(s, out var ip) ? ip : throw new ArgumentException(s);

    private static RangeSet Set(params string[] ranges) =>
        RangeSet.Build(ranges.Select(r => IpRange.TryParse(r, out var x) ? x : throw new ArgumentException(r)));

    private static string[] Show(RangeSet set) => set.Ranges.Select(r => r.ToFirewallString()).ToArray();

    [Fact]
    public void Build_fusionne_les_chevauchements_et_les_plages_contigues()
    {
        var set = Set("1.1.1.5", "1.1.1.0-1.1.1.9", "1.1.1.10/31", "8.8.8.8");
        Assert.Equal(["1.1.1.0-1.1.1.11", "8.8.8.8"], Show(set));
        Assert.Equal(13UL, set.AddressCount);
    }

    [Fact]
    public void Contains_trouve_les_ip_par_dichotomie()
    {
        var set = Set("10.0.0.0/8", "192.168.1.0/24", "8.8.8.8");
        Assert.True(set.Contains(Ip("10.20.30.40")));
        Assert.True(set.Contains(Ip("192.168.1.255")));
        Assert.True(set.Contains(Ip("8.8.8.8")));
        Assert.False(set.Contains(Ip("8.8.8.9")));
        Assert.False(set.Contains(Ip("192.168.2.0")));
    }

    [Fact]
    public void Build_gere_les_bornes_extremes()
    {
        var set = Set("0.0.0.0/0", "255.255.255.255");
        Assert.Equal(["0.0.0.0-255.255.255.255"], Show(set));
        Assert.Equal(1UL << 32, set.AddressCount);
    }

    [Fact]
    public void Subtract_retire_la_liste_blanche()
    {
        var blocked = Set("1.0.0.0-1.0.0.255", "2.0.0.0-2.0.0.10");
        var white = Set("1.0.0.10-1.0.0.19", "1.0.0.250-2.0.0.5");
        Assert.Equal(["1.0.0.0-1.0.0.9", "1.0.0.20-1.0.0.249", "2.0.0.6-2.0.0.10"], Show(blocked.Subtract(white)));
    }

    [Fact]
    public void Subtract_jusqua_la_derniere_adresse_ne_deborde_pas()
    {
        var all = Set("255.255.255.0/24");
        Assert.Equal(0, all.Subtract(Set("240.0.0.0/4")).Count);
    }

    [Fact]
    public void AtLeast_garde_les_ip_citees_par_plusieurs_listes()
    {
        var a = Set("1.0.0.0-1.0.0.100");
        var b = Set("1.0.0.50-1.0.0.150");
        var c = Set("1.0.0.90-1.0.0.95", "9.9.9.9");

        Assert.Equal(["1.0.0.50-1.0.0.100"], Show(RangeSet.AtLeast([a, b, c], 2)));
        Assert.Equal(["1.0.0.90-1.0.0.95"], Show(RangeSet.AtLeast([a, b, c], 3)));
        Assert.Equal(0, RangeSet.AtLeast([a, b], 3).Count);
    }

    [Fact]
    public void La_liste_blanche_contient_toujours_les_reseaux_prives()
    {
        var white = Whitelist.Build(["93.184.216.34", "pas une ip"]);
        Assert.True(white.Contains(Ip("192.168.1.1")));
        Assert.True(white.Contains(Ip("127.0.0.1")));
        Assert.True(white.Contains(Ip("93.184.216.34")));
        Assert.True(white.Contains(Ip("8.8.8.8")));       // DNS public : toujours autorisé
        Assert.False(white.Contains(Ip("8.8.8.9")));      // mais pas ses voisins
        Assert.False(white.Contains(Ip("93.184.216.35")));
    }
}
