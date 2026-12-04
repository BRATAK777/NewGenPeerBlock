using System.Globalization;
using NewGenPeerBlock.Core.Firewall;
using NewGenPeerBlock.Core.Monitoring;
using NewGenPeerBlock.Core.Net;
using NewGenPeerBlock.Core.Reports;

namespace NewGenPeerBlock.Tests;

public class HtmlReportTests
{
    private static readonly DateTime Now = new(2026, 12, 4, 15, 30, 0);

    private static ReportInput Sample(string domain = "www.fbi.gov", string process = "msedge.exe")
    {
        var stats = new PacketStats();
        stats.Add(Now.AddDays(-3), "level1, Government · FBI", process, "TCP", true, "13.227.231.73", "US", domain);
        stats.Add(Now.AddHours(-1), "IPsum · Tor exit", "qbittorrent.exe", "UDP", false, "185.220.101.1", "DE");
        return new ReportInput
        {
            Now = Now,
            Stats = stats,
            Detections = [new Detection(Now, "level1", process, 42, "192.168.1.2:50000", "13.227.231.73:443", "TCP", "Journalisé") { Domain = domain }],
            ProtectionActive = true,
            ActiveLists = ["level1", "IPsum"],
            BlockedAddresses = 1_234_567,
            AllowedPorts = "TCP 80, 443",
            Version = "v1.0",
            CountryName = code => code == "US" ? "États-Unis" : CountryDatabase.NameOf(code),
            Map = [new MapShape("US", "États-Unis", "M10,10 L20,10 L20,20Z"), new MapShape("FR", "France", "M30,30 L40,30 L40,40Z")],
        };
    }

    [Fact]
    public void Contains_the_figures_the_rankings_and_the_alerts()
    {
        string html = HtmlReport.Build(Sample());
        Assert.StartsWith("<!DOCTYPE html>", html);
        Assert.Contains("Protection active", html);
        Assert.Contains("1 234 567", html.Replace(' ', ' ').Replace(' ', ' '));
        Assert.Contains("level1, IPsum", html);
        Assert.Contains("États-Unis", html);
        Assert.Contains("www.fbi.gov", html);
        Assert.Contains("13.227.231.73:443", html);
        Assert.Contains("depuis le 1er décembre 2026", html);
        Assert.Contains("class=\"hot\"", html);   // les États-Unis sont colorés
        Assert.Contains("class=\"land\"", html);  // la France non
    }

    [Fact]
    public void Text_from_the_network_cannot_inject_html()
    {
        string html = HtmlReport.Build(Sample(domain: "<script>alert('x')</script>.evil", process: "\"><img src=x onerror=alert(1)>"));
        Assert.DoesNotContain("<script>", html);
        Assert.DoesNotContain("<img", html);
        Assert.Contains("&lt;script&gt;", html);
        Assert.Contains("default-src 'none'", html); // et la page interdit les scripts de toute façon
    }

    [Fact]
    public void Loads_nothing_from_the_internet()
    {
        string html = HtmlReport.Build(Sample());
        Assert.DoesNotContain("http://", html);
        Assert.DoesNotContain("https://", html);
        Assert.DoesNotContain("<script", html);
    }

    [Fact]
    public void Svg_numbers_use_a_dot_whatever_the_windows_language()
    {
        var before = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = CultureInfo.GetCultureInfo("fr-FR");
            string html = HtmlReport.Build(Sample());
            Assert.Matches(@"fill-opacity=""[01](\.\d+)?""", html);
            Assert.DoesNotMatch(@"(x|y|width|height)=""\d+,\d", html);
        }
        finally
        {
            CultureInfo.CurrentCulture = before;
        }
    }

    [Fact]
    public void Works_with_nothing_blocked_yet()
    {
        var empty = new ReportInput { Now = Now, Stats = new PacketStats() };
        string html = HtmlReport.Build(empty);
        Assert.Contains("rien de bloqué pour l&#39;instant", html);
        Assert.Contains("Protection désactivée", html);
        Assert.Contains("Aucune alerte", html);
    }

    [Fact]
    public void File_name_and_french_dates()
    {
        Assert.Equal("Rapport NewGenPeerBlock 2026-12-04.html", HtmlReport.FileName(Now));
        Assert.Equal("1er décembre 2026", HtmlReport.Date(new DateTime(2026, 12, 1)));
        Assert.Equal("4 décembre 2026", HtmlReport.Date(Now));
    }

    [Fact]
    public void Small_countries_have_french_names()
    {
        Assert.Equal("Singapour", CountryDatabase.NameOf("SG"));
        Assert.Equal("La Réunion", CountryDatabase.NameOf("re"));
        Assert.Equal("Russia", CountryDatabase.NameOf("RU")); // repli : nom anglais, jamais « Россия »
    }
}
