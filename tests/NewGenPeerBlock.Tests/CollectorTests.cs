using System.IO.Compression;
using System.Text;
using NewGenPeerBlock.Core.Lists;

namespace NewGenPeerBlock.Tests;

public class CollectorTests
{
    private const string P2PList = "\"Agios Panteleimon\" General Hospital:62.1.161.128-62.1.161.143\n# commentaire\n1.2.3.4\n";

    private static readonly BlocklistSource Source = new()
    {
        Id = "test", Name = "Test", Url = "", Category = "Test",
    };

    [Fact]
    public void DecodeText_lit_le_texte_brut()
    {
        Assert.Equal(P2PList, BlocklistCollector.DecodeText(Encoding.UTF8.GetBytes(P2PList)));
    }

    [Fact]
    public void DecodeText_decompresse_le_gzip()
    {
        using var ms = new MemoryStream();
        using (var gz = new GZipStream(ms, CompressionMode.Compress, leaveOpen: true))
            gz.Write(Encoding.UTF8.GetBytes(P2PList));

        Assert.Equal(P2PList, BlocklistCollector.DecodeText(ms.ToArray()));
    }

    [Fact]
    public void DecodeText_ouvre_le_zip()
    {
        using var ms = new MemoryStream();
        using (var zip = new ZipArchive(ms, ZipArchiveMode.Create, leaveOpen: true))
        {
            using var writer = new StreamWriter(zip.CreateEntry("wael.list.p2p").Open());
            writer.Write(P2PList);
        }

        Assert.Contains("62.1.161.128-62.1.161.143", BlocklistCollector.DecodeText(ms.ToArray()));
    }

    [Fact]
    public void Parse_une_liste_P2P_historique()
    {
        var snapshot = BlocklistCollector.Parse(Source, new StringReader(P2PList), null);
        Assert.Equal(2, snapshot.Ranges.Count);
        Assert.Equal(17UL, snapshot.Ranges.AddressCount); // 16 pour l'hôpital + 1
    }
}
