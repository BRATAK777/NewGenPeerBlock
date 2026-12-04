using NewGenPeerBlock.Core.Firewall;

namespace NewGenPeerBlock.Tests;

public class PacketStatsTests
{
    [Fact]
    public void Description_is_split_into_lists_and_range_names()
    {
        var (lists, names) = PacketStats.Split("level1, Government · Central Intelligence Agency (United States) / FBI");
        Assert.Equal(["level1", "Government"], lists);
        Assert.Equal(["Central Intelligence Agency (United States)", "FBI"], names);

        var (only, none) = PacketStats.Split("IPsum");
        Assert.Equal(["IPsum"], only);
        Assert.Empty(none);
    }

    [Fact]
    public void Counts_by_list_range_process_and_hour()
    {
        var stats = new PacketStats();
        var t = new DateTime(2026, 12, 4, 14, 10, 0);
        stats.Add(t, "level1, Government · CIA", "System", "UDP", true, "162.45.1.2");
        stats.Add(t.AddMinutes(5), "Government · CIA", "System", "ICMP", true, "162.45.1.2");
        stats.Add(t.AddHours(-2), "level1 · General Electric Company", "GameManagerService3", "TCP", true, "3.223.36.136");
        stats.Add(t, "IPsum", "", "TCP", false, "185.220.101.1");

        Assert.Equal(4, stats.Total);
        Assert.Equal(3, stats.Outgoing);
        Assert.Equal(3, stats.DistinctAddresses);
        Assert.Equal(2, stats.DistinctProcesses); // un paquet sans programme ne compte pas
        Assert.Equal(("Government", 2), stats.TopLists()[0]);
        Assert.Equal(("CIA", 2), stats.TopRanges()[0]);
        Assert.Equal(("System", 2), stats.TopProcesses()[0]);
        Assert.Equal(("TCP", 2), stats.Protocols()[0]);

        var hours = stats.PerHour(t.AddMinutes(30), 3);
        Assert.Equal([1, 0, 3], hours.Select(h => h.Count)); // 12 h, 13 h, 14 h
        Assert.Equal(new DateTime(2026, 12, 4, 14, 0, 0), hours[^1].Hour);

        stats.Clear();
        Assert.Equal(0, stats.Total);
        Assert.Empty(stats.TopLists());
    }
}
