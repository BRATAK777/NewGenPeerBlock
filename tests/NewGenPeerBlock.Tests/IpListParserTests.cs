using NewGenPeerBlock.Core.Lists;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Tests;

public class IpListParserTests
{
    private static uint Ip(string s) => IPv4.TryParse(s, out var ip) ? ip : throw new ArgumentException(s);

    [Theory]
    [InlineData("1.2.3.4", "1.2.3.4", "1.2.3.4", 1)]                                  // Feodo, CINS…
    [InlineData("1.2.3.0/24 ; SBL123456", "1.2.3.0", "1.2.3.255", 1)]                 // Spamhaus DROP
    [InlineData("45.9.20.1\t7", "45.9.20.1", "45.9.20.1", 7)]                         // IPsum
    [InlineData("Some Org, Inc:5.6.7.0-5.6.7.127", "5.6.7.0", "5.6.7.127", 1)]       // format P2P PeerBlock
    [InlineData("  10.0.0.0/8   # commentaire", "10.0.0.0", "10.255.255.255", 1)]
    [InlineData("001.000.128.000 - 001.000.255.255 , 000 , TOT Public Company", "1.0.128.0", "1.0.255.255", 1)] // DAT eMule
    public void Parse_les_formats_connus(string line, string start, string end, int score)
    {
        Assert.True(IpListParser.TryParseLine(line, out var entry));
        Assert.Equal(Ip(start), entry.Range.Start);
        Assert.Equal(Ip(end), entry.Range.End);
        Assert.Equal(score, entry.Score);
    }

    [Theory]
    [InlineData("")]
    [InlineData("# Spamhaus DROP List")]
    [InlineData("; Last-Modified: today")]
    [InlineData("256.1.1.1")]
    [InlineData("1.2.3")]
    [InlineData("1")]                   // IPAddress.TryParse l'accepterait !
    [InlineData("1.2.3.4/33")]
    [InlineData("5.5.5.5-1.1.1.1")]     // plage à l'envers
    [InlineData("001.002.003.000 - 001.002.003.255 , 200 , Autorisé")] // DAT : niveau ≥ 128 = pas bloqué
    public void Ignore_les_lignes_invalides(string line)
    {
        Assert.False(IpListParser.TryParseLine(line, out _));
    }
}
