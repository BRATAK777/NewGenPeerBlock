using NewGenPeerBlock.Core.Lists;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Tests;

public class StaleListCheckTests
{
    private static RangeSet Set(params string[] cidrs) =>
        RangeSet.Build(cidrs.Select(c => IpRange.TryParse(c, out var r) ? r : throw new FormatException(c)));

    private static SourceSnapshot List(string name, string text, bool isFilter = false)
    {
        var source = new BlocklistSource { Id = name, Name = name, Url = "https://exemple.test/" + name, Category = "Test", IsFilter = isFilter, Enabled = true };
        return BlocklistCollector.Parse(source, new StringReader(text), null);
    }

    private static readonly (string, string, RangeSet)[] Aws = [("Amazon AWS", "Amazon", Set("3.0.0.0/9"))];

    [Fact]
    public void Old_owner_name_is_reported()
    {
        var level1 = List("level1", "General Electric Company:3.0.0.0-3.255.255.255\nFBI:153.31.0.0-153.31.127.255");
        var overlap = Assert.Single(StaleListCheck.Find([level1], Aws));

        Assert.Equal(8_388_608UL, overlap.Addresses); // le /9 d'AWS dans le /8 de la liste
        Assert.Equal("General Electric Company", overlap.OldName);
        Assert.False(overlap.OnPurpose);
        Assert.Contains("appartiennent aujourd'hui à Amazon AWS", overlap.Text);
    }

    [Fact]
    public void Small_overlaps_filters_and_named_lists_are_ignored()
    {
        var small = List("small", "Hébergeur:3.0.0.0-3.0.0.255");                        // 256 adresses : rien à dire
        var country = List("Etats-Unis", "3.0.0.0/8", isFilter: true);                   // géoblocage voulu
        var amazonList = List("Amazon (Bluetack)", "Amazon:3.0.0.0-3.255.255.255");       // la liste porte le nom du service
        Assert.Empty(StaleListCheck.Find([small, country, amazonList], Aws));
    }

    [Fact]
    public void List_naming_the_service_blocks_it_on_purpose()
    {
        var rangetest = List("rangetest", "Amazon EC2:3.0.0.0-3.1.255.255");
        var overlap = Assert.Single(StaleListCheck.Find([rangetest], Aws));
        Assert.True(overlap.OnPurpose);
        Assert.Contains("bloque exprès", overlap.Text);
    }

    [Fact]
    public void Range_named_like_the_list_gives_no_old_name()
    {
        var usGov = List("US Government Blacklist (Squidblacklist)", "US Government Blacklist:3.0.0.0-3.255.255.255");
        var overlap = Assert.Single(StaleListCheck.Find([usGov], Aws));
        Assert.Null(overlap.OldName);
        Assert.DoesNotContain("nomme encore", overlap.Text);
    }

    [Fact]
    public void Intersect_keeps_common_addresses_only()
    {
        var common = StaleListCheck.Intersect(Set("10.0.0.0/8"), Set("10.5.0.0/16", "11.0.0.0/8"));
        Assert.Equal(65_536UL, common.AddressCount);
    }
}
