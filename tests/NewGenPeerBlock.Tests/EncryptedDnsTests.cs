using NewGenPeerBlock.Core.Dns;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Tests;

public class EncryptedDnsTests
{
    private static NetAddress Ip(string text)
    {
        Assert.True(NetAddress.TryParse(text, out var a));
        return a;
    }

    [Fact]
    public void Recognizes_encrypted_dns_connections()
    {
        Assert.Equal("Cloudflare (1.1.1.1), DNS sur HTTPS", EncryptedDns.Identify(Ip("1.1.1.1"), 443));
        Assert.Contains("Google", EncryptedDns.Identify(Ip("2001:4860:4860::8888"), 443));
        Assert.Contains("DNS sur TLS", EncryptedDns.Identify(Ip("9.9.9.9"), 853));
        Assert.Equal("DNS sur TLS (port 853)", EncryptedDns.Identify(Ip("203.0.113.5"), 853)); // serveur inconnu, mais port du DoT
        Assert.Null(EncryptedDns.Identify(Ip("1.1.1.1"), 53));       // DNS en clair : il passe déjà par le filtre
        Assert.Null(EncryptedDns.Identify(Ip("13.227.231.73"), 443)); // un site web ordinaire
    }

    [Fact]
    public void Firefox_canary_domain()
    {
        Assert.True(EncryptedDns.IsCanary("use-application-dns.net"));
        Assert.True(EncryptedDns.IsCanary("USE-APPLICATION-DNS.NET."));
        Assert.False(EncryptedDns.IsCanary("application-dns.net"));
        Assert.False(EncryptedDns.IsCanary("notuse-application-dns.net"));
    }

    [Fact]
    public async Task The_filter_answers_does_not_exist_to_the_canary_without_asking_anyone()
    {
        using var filter = new DnsFilterServer([]); // aucun serveur : une question transmise échouerait (SERVFAIL)
        byte[] response = (await filter.AnswerAsync(DnsMessageTests.Query("use-application-dns.net"), false, CancellationToken.None))!;
        Assert.Equal(3, response[3] & 0x0F); // NXDOMAIN : Firefox garde le DNS du système

        filter.BlockFirefoxDoh = false;
        response = (await filter.AnswerAsync(DnsMessageTests.Query("use-application-dns.net"), false, CancellationToken.None))!;
        Assert.Equal(2, response[3] & 0x0F); // transmis (et ici, personne pour répondre)
    }

    [Fact]
    public void Upstream_choices_have_a_doh_address()
    {
        var upstreams = EncryptedDns.Providers.Where(p => p.CanUpstream).ToList();
        Assert.True(upstreams.Count >= 4);
        Assert.All(upstreams, p => Assert.Equal("https", p.DohUri.Scheme));
        Assert.Equal("https://cloudflare-dns.com/dns-query", EncryptedDns.Find("cloudflare")!.DohUri.ToString());
        Assert.Null(EncryptedDns.Find("inconnu"));
    }
}
