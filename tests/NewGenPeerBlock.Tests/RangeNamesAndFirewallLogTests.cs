using NewGenPeerBlock.Core.Firewall;
using NewGenPeerBlock.Core.Lists;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Tests;

public class RangeNamesTests
{
    private static uint Ip(string text) => IPv4.TryParse(text, out uint ip) ? ip : throw new FormatException(text);

    [Fact]
    public void P2P_and_DAT_lines_keep_their_name()
    {
        Assert.True(IpListParser.TryParseLine("FBI ACADEMY:12.26.74.224-12.26.74.255", out var p2p));
        Assert.Equal("FBI ACADEMY", p2p.Name);

        Assert.True(IpListParser.TryParseLine("004.019.032.016 - 004.019.032.031 , 000 , Law Enforcement Online - FBI", out var dat));
        Assert.Equal("Law Enforcement Online - FBI", dat.Name);

        Assert.True(IpListParser.TryParseLine("1.2.3.0/24 ; SBL123", out var cidr));
        Assert.Null(cidr.Name); // les listes de menaces ne nomment pas leurs plages
    }

    [Theory]
    [InlineData("Central Intelligence AgencyUnited States", "Central Intelligence Agency (United States)")]
    [InlineData("Ministry of Justice of GeorgiaGeorgia", "Ministry of Justice of Georgia (Georgia)")]
    [InlineData("Balakovo branch MTS OJSCRussian Federation", "Balakovo branch MTS OJSC (Russian Federation)")]
    [InlineData("FBI ACADEMY", "FBI ACADEMY")]
    [InlineData("McDonald Corporation", "McDonald Corporation")]
    public void Glued_country_is_separated(string raw, string expected) => Assert.Equal(expected, RangeNameText.Clean(raw));

    [Fact]
    public void Finds_the_most_precise_name()
    {
        var builder = new RangeNames.Builder();
        builder.Add(new IpRange(Ip("10.0.0.0"), Ip("10.0.255.255")), "Ministère");
        builder.Add(new IpRange(Ip("10.0.5.0"), Ip("10.0.5.255")), "Agence");
        builder.Add(new IpRange(Ip("20.0.0.0"), Ip("20.0.0.9")), "Ministère");
        var names = builder.Build();

        Assert.Equal("Ministère", names.Find(Ip("10.0.0.1")));
        Assert.Equal("Agence", names.Find(Ip("10.0.5.7")));
        Assert.Equal("Ministère", names.Find(Ip("10.0.6.0"))); // après la plage imbriquée, on retrouve la grande
        Assert.Equal("Ministère", names.Find(Ip("20.0.0.9")));
        Assert.Null(names.Find(Ip("20.0.0.10")));
        Assert.Null(names.Find(Ip("9.255.255.255")));
    }

    [Fact]
    public void Works_up_to_the_last_address()
    {
        var builder = new RangeNames.Builder();
        builder.Add(new IpRange(0, uint.MaxValue), "Tout Internet");
        builder.Add(new IpRange(Ip("255.255.255.0"), uint.MaxValue), "Fin");
        var names = builder.Build();

        Assert.Equal("Tout Internet", names.Find(0));
        Assert.Equal("Fin", names.Find(uint.MaxValue));
    }

    [Fact]
    public void Database_describes_an_address_with_lists_and_range_name()
    {
        var source = new BlocklistSource { Id = "gov", Name = "Government", Url = "https://exemple.test/gov", Category = "Test", Enabled = true };
        var snapshot = BlocklistCollector.Parse(source, new StringReader(
            "Central Intelligence Agency:162.45.0.0-162.45.255.255\nFBI Criminal Justice Information Systems:153.31.0.0-153.31.127.255"), null);
        var database = new ThreatDatabase([snapshot]);

        Assert.Equal("Government · Central Intelligence Agency", database.Describe(NetAddress.V4(Ip("162.45.1.2"))));
        Assert.Equal("FBI Criminal Justice Information Systems", database.RangeName(NetAddress.V4(Ip("153.31.0.1"))));
        Assert.Equal("", database.Describe(NetAddress.V4(Ip("8.8.8.8"))));
    }
}

public class FirewallLogTests
{
    private const string Header = "#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid";

    [Fact]
    public void Outgoing_drop_has_the_destination_as_remote()
    {
        var fields = FirewallLogParser.ReadFields(Header)!;
        Assert.True(FirewallLogParser.TryParse("2026-12-04 05:40:01 DROP UDP 192.168.1.10 162.45.1.2 51234 53 0 - - - - - - - SEND 1234", fields, out var p));

        Assert.True(p.Outgoing);
        Assert.Equal("UDP", p.Protocol);
        Assert.Equal("162.45.1.2", p.Remote.ToString());
        Assert.Equal(53, p.RemotePort);
        Assert.Equal(51234, p.LocalPort);
        Assert.Equal(1234, p.ProcessId);
        Assert.Equal(new DateTime(2026, 12, 4, 5, 40, 1), p.Time);
    }

    [Fact]
    public void Incoming_drop_has_the_source_as_remote()
    {
        var fields = FirewallLogParser.ReadFields(Header)!;
        Assert.True(FirewallLogParser.TryParse("2026-12-04 05:40:02 DROP TCP 153.31.0.1 192.168.1.10 443 50000 52 S 1 0 64240 - - - RECEIVE 0", fields, out var p));
        Assert.False(p.Outgoing);
        Assert.Equal("153.31.0.1", p.Remote.ToString());
        Assert.Equal(443, p.RemotePort);
    }

    [Fact]
    public void Allowed_packets_and_comments_are_ignored()
    {
        var fields = FirewallLogParser.DefaultFields;
        Assert.False(FirewallLogParser.TryParse("2026-12-04 05:40:01 ALLOW TCP 1.1.1.1 2.2.2.2 1 2 0 - - - - - - - SEND", fields, out _));
        Assert.False(FirewallLogParser.TryParse("#Version: 1.5", fields, out _));
        Assert.False(FirewallLogParser.TryParse("2026-12-04 05:40", fields, out _)); // ligne coupée
    }

    [Fact]
    public void Older_windows_without_pid_column()
    {
        var fields = FirewallLogParser.ReadFields("#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path")!;
        Assert.True(FirewallLogParser.TryParse("2026-12-04 05:40:01 DROP ICMP 192.168.1.10 162.45.1.2 - - 60 - - - - 8 0 - SEND", fields, out var p));
        Assert.Null(p.ProcessId);
        Assert.Null(p.RemotePort);
    }

    [Fact]
    public void Reader_follows_the_file_like_tail()
    {
        string file = Path.Combine(Path.GetTempPath(), $"pfirewall-test-{Guid.NewGuid():N}.log");
        try
        {
            File.WriteAllText(file, "#Version: 1.5\r\n" + Header + "\r\n2026-12-04 05:40:01 DROP UDP 192.168.1.10 162.45.1.2 51234 53 0 - - - - - - - SEND 1\r\n");
            var reader = new FirewallLogReader(file);
            Assert.Single(reader.ReadNew());
            Assert.Empty(reader.ReadNew());

            // Une ligne en cours d'écriture n'est lue qu'une fois terminée.
            File.AppendAllText(file, "2026-12-04 05:40:05 DROP TCP 192.168.1.10 153.31.0.1 50001 443 0 - - - - - - - SEN");
            Assert.Empty(reader.ReadNew());
            File.AppendAllText(file, "D 2\r\n");
            var packet = Assert.Single(reader.ReadNew());
            Assert.Equal("153.31.0.1", packet.Remote.ToString());

            // Windows recommence le fichier : on repart du début.
            File.WriteAllText(file, Header + "\r\n2026-12-04 06:00:00 DROP UDP 192.168.1.10 162.45.9.9 1 2 0 - - - - - - - SEND 3\r\n");
            Assert.Equal("162.45.9.9", Assert.Single(reader.ReadNew()).Remote.ToString());
        }
        finally
        {
            File.Delete(file);
        }
    }

    [Fact]
    public void Powershell_profiles_json_one_or_many()
    {
        var many = FirewallLogging.ParseProfiles("""[{"Name":"Domain","LogBlocked":"False","LogFileName":"%systemroot%\\x.log"},{"Name":"Public","LogBlocked":"NotConfigured","LogFileName":"y.log"}]""");
        Assert.Equal(["Domain", "Public"], many.Select(p => p.Name));
        Assert.Equal("NotConfigured", many[1].LogBlocked);

        var one = FirewallLogging.ParseProfiles("""{"Name":"Private","LogBlocked":"True","LogFileName":"z.log"}""");
        Assert.Equal("True", Assert.Single(one).LogBlocked);
    }
}
