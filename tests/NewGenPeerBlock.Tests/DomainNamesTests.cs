using System.Net;
using NewGenPeerBlock.Core.Dns;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Tests;

public class DomainNamesTests
{
    /// <summary>
    /// Une vraie réponse, construite à la main : www.fbi.gov → CNAME d1.cloudfront.net → A 13.227.231.73,
    /// avec un pointeur de compression (0xC00C) vers le nom de la question, comme le font les serveurs DNS.
    /// </summary>
    private static byte[] FbiResponse()
    {
        var m = new List<byte>
        {
            0x12, 0x34, 0x81, 0x80, // identifiant, drapeaux : réponse, récursion
            0x00, 0x01, 0x00, 0x02, // 1 question, 2 réponses
            0x00, 0x00, 0x00, 0x00,
        };
        void Name(params string[] labels) { foreach (var l in labels) { m.Add((byte)l.Length); m.AddRange(System.Text.Encoding.ASCII.GetBytes(l)); } m.Add(0); }
        Name("www", "fbi", "gov");
        m.AddRange([0x00, 0x01, 0x00, 0x01]);                     // type A, classe IN
        // Réponse 1 : CNAME, nom compressé (pointeur vers la question à l'octet 12)
        m.AddRange([0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60]);
        var target = new List<byte>();
        foreach (var l in new[] { "d1", "cloudfront", "net" }) { target.Add((byte)l.Length); target.AddRange(System.Text.Encoding.ASCII.GetBytes(l)); }
        target.Add(0);
        int cnameOffset = m.Count + 2;
        m.AddRange([0x00, (byte)target.Count]);
        m.AddRange(target);
        // Réponse 2 : A 13.227.231.73, nom compressé vers le CNAME
        m.AddRange([0xC0, (byte)cnameOffset, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0x00, 0x04, 13, 227, 231, 73]);
        return [.. m];
    }

    [Fact]
    public void Answers_keep_the_requested_name_through_a_cname()
    {
        Assert.True(DnsMessage.TryReadAnswers(FbiResponse(), out string name, out var addresses));
        Assert.Equal("www.fbi.gov", name);
        Assert.Equal(IPAddress.Parse("13.227.231.73"), Assert.Single(addresses));
    }

    [Fact]
    public void A_query_or_a_truncated_message_is_not_read_as_answers()
    {
        var query = FbiResponse();
        query[2] = 0x01; // drapeau « réponse » retiré
        Assert.False(DnsMessage.TryReadAnswers(query, out _, out _));
        Assert.False(DnsMessage.TryReadAnswers(FbiResponse()[..40], out _, out _));
    }

    [Fact]
    public void Direct_name_wins_over_reverse_dns()
    {
        var names = new DomainNames();
        NetAddress.TryParse("13.227.231.73", out var ip);
        names.Remember("www.fbi.gov", [ip]);
        Assert.Equal("www.fbi.gov", names.Find(ip)!.Text);

        NetAddress.TryParse("2001:db8::1", out var ip6);
        Assert.Null(names.Find(ip6));
        names.Remember("exemple.fr.", [IPAddress.Parse("2001:db8::1")]);
        Assert.Equal("exemple.fr", names.Find(ip6)!.Name); // point final retiré, IPv6 compris
    }

    [Fact]
    public void Reverse_names_are_marked_as_approximate() =>
        Assert.Equal("≈ server-13-227-231-73.fra56.r.cloudfront.net", new DomainName("server-13-227-231-73.fra56.r.cloudfront.net", true).Text);
}
