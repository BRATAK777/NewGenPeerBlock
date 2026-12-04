using NewGenPeerBlock.Core.Firewall;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Tests;

public class CountryDatabaseTests
{
    private static NetAddress Ip(string text)
    {
        Assert.True(NetAddress.TryParse(text, out var address));
        return address;
    }

    private static readonly string[] Lines =
    [
        "2|ripencc|20261203|123456|19830705|20261203|+0100",       // en-tête
        "ripencc|*|ipv4|*|80000|summary",                          // résumé
        "ripencc|FR|ipv4|2.0.0.0|1048576|20100712|allocated",      // 2.0.0.0 → 2.15.255.255
        "arin|US|ipv4|13.224.0.0|262144|20160406|allocated",       // 13.224.0.0 → 13.227.255.255
        "ripencc|DE|ipv4|185.220.100.0|1024|20160418|assigned",
        "ripencc|ZZ|ipv4|5.0.0.0|256||reserved",                   // pas attribué
        "apnic|JP|ipv4|1.0.16.0|4096|20110412|available",          // libre : ignoré
        "ripencc|FR|ipv6|2a01:cb00::|32|20090709|allocated",
        "abimée|ligne",
    ];

    [Fact]
    public void Finds_the_country_of_ipv4_and_ipv6_addresses()
    {
        var db = CountryDatabase.Parse(Lines);
        Assert.Equal(4, db.Count);
        Assert.Equal("FR", db.Find(Ip("2.0.0.1")));
        Assert.Equal("FR", db.Find(Ip("2.15.255.255")));
        Assert.Null(db.Find(Ip("2.16.0.0")));          // juste après le bloc
        Assert.Equal("US", db.Find(Ip("13.227.231.73")));
        Assert.Equal("DE", db.Find(Ip("185.220.101.1")));
        Assert.Equal("FR", db.Find(Ip("2a01:cb00:1234::1")));
        Assert.Null(db.Find(Ip("2a01:cb01::1")));
    }

    [Fact]
    public void Ignores_reserved_free_and_private_blocks()
    {
        var db = CountryDatabase.Parse(Lines);
        Assert.Null(db.Find(Ip("5.0.0.1")));      // ZZ
        Assert.Null(db.Find(Ip("1.0.16.1")));     // available
        Assert.Null(db.Find(Ip("192.168.1.1")));  // adresse privée
        Assert.Null(CountryDatabase.Empty.Find(Ip("8.8.8.8")));
    }

    [Fact]
    public void Loads_only_the_registry_files_in_the_cache()
    {
        string dir = Path.Combine(Path.GetTempPath(), "ngpb-pays-" + Guid.NewGuid().ToString("N"));
        try
        {
            Assert.Equal(0, CountryDatabase.LoadCache(dir).Count);
            Assert.Equal(5, CountryDatabase.Outdated(dir, DateTime.Now).Count());

            Directory.CreateDirectory(dir);
            File.WriteAllLines(CountryDatabase.CacheFile(dir, "ripencc"), Lines);
            Assert.Equal("FR", CountryDatabase.LoadCache(dir).Find(Ip("2.1.2.3")));
            Assert.Equal(4, CountryDatabase.Outdated(dir, DateTime.Now).Count());
            Assert.Equal(5, CountryDatabase.Outdated(dir, DateTime.Now.AddDays(31)).Count());
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, true);
        }
    }

    [Fact]
    public void Country_names_are_readable()
    {
        Assert.NotEqual("US", CountryDatabase.NameOf("US"));
        Assert.Equal("??", CountryDatabase.NameOf("??"));
    }
}

public class SavedPacketStatsTests
{
    [Fact]
    public void Counters_survive_a_restart()
    {
        string path = Path.Combine(Path.GetTempPath(), "ngpb-stats-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var t = new DateTime(2026, 12, 4, 14, 10, 0);
            var before = new PacketStats();
            before.Add(t, "level1, Government · FBI", "msedge.exe", "TCP", true, "13.227.231.73", "US", "www.fbi.gov");
            before.Add(t.AddMinutes(1), "level1 · FBI", "msedge.exe", "UDP", true, "13.227.231.74", "US", "www.fbi.gov");
            before.Add(t.AddHours(-1), "IPsum", "", "TCP", false, "185.220.101.1", "DE");
            before.Save(path, t);

            var after = new PacketStats();
            after.Load(path);
            Assert.Equal(3, after.Total);
            Assert.Equal(2, after.Outgoing);
            Assert.Equal(3, after.DistinctAddresses);
            Assert.Equal(t.AddHours(-1), after.Since); // le plus ancien paquet, pas le premier reçu
            Assert.Equal(("US", 2), after.TopCountries()[0]);
            Assert.Equal(1, after.Countries["DE"]);
            Assert.Equal(("www.fbi.gov", 2), after.TopDomains()[0]);
            Assert.Equal(("level1", 2), after.TopLists()[0]);
            Assert.Equal([1, 2], after.PerHour(t, 2).Select(h => h.Count));
            Assert.Equal(3, after.PerDay(t, 1)[0].Count);

            // et le comptage continue par-dessus
            after.Add(t.AddMinutes(2), "IPsum", "", "TCP", true, "185.220.101.1", "DE");
            Assert.Equal(4, after.Total);
            Assert.Equal(3, after.DistinctAddresses);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Old_hours_are_forgotten_and_a_broken_file_is_ignored()
    {
        string path = Path.Combine(Path.GetTempPath(), "ngpb-stats-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            var now = new DateTime(2026, 12, 4, 14, 0, 0);
            var stats = new PacketStats();
            stats.Add(now.AddDays(-40), "IPsum", "", "TCP", true, "1.2.3.4");
            stats.Add(now, "IPsum", "", "TCP", true, "1.2.3.5");
            stats.Save(path, now);

            var reloaded = new PacketStats();
            reloaded.Load(path);
            Assert.Equal(2, reloaded.Total);                       // le total reste
            Assert.Equal(0, reloaded.PerDay(now.AddDays(-40), 1)[0].Count); // mais l'heure de 40 jours est oubliée

            File.WriteAllText(path, "{ pas du json");
            var broken = new PacketStats();
            broken.Load(path);
            Assert.Equal(0, broken.Total);

            var missing = new PacketStats();
            missing.Load(path + ".absent");
            Assert.Null(missing.Since);
        }
        finally
        {
            File.Delete(path);
        }
    }
}
