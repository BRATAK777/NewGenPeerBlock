using System.IO.Compression;
using System.Text;
using NewGenPeerBlock.Core.Lists;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Tests;

public sealed class BundledListsTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "ngpb-tests-" + Guid.NewGuid().ToString("N"));

    public BundledListsTests() => Directory.CreateDirectory(_folder);

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private void WriteGz(string fileName, string content)
    {
        using var file = File.Create(Path.Combine(_folder, fileName));
        using var gz = new GZipStream(file, CompressionMode.Compress);
        gz.Write(Encoding.UTF8.GetBytes(content));
    }

    [Fact]
    public void Reconnait_les_fichiers_iBlocklist_par_leur_identifiant()
    {
        WriteGz("ydxerpxkpcfqjaybcssw.gz", "Some Org:5.6.7.0-5.6.7.255\n");    // level1
        WriteGz("nrylrfwkqpcnqfszvunb.p2p.gz", "Seedbox:9.9.9.0-9.9.9.255\n"); // P2P Allow
        File.WriteAllText(Path.Combine(_folder, "ma-liste.txt"), "1.2.3.4\n");
        File.WriteAllText(Path.Combine(_folder, "notes.md"), "ignoré");

        var sources = BundledLists.Discover(_folder);

        Assert.Equal(3, sources.Count);
        var level1 = Assert.Single(sources, s => s.Name == "level1 (Bluetack)");
        Assert.Equal("Anti-P2P (historique)", level1.Category);
        Assert.Equal(ListKind.Block, level1.Kind);
        Assert.True(level1.IsBundled);
        Assert.Equal(ListKind.Allow, Assert.Single(sources, s => s.Name == "P2P Allow (I-Blocklist)").Kind);
        Assert.Single(sources, s => s.Name == "ma-liste" && s.Category == "Liste intégrée");
    }

    [Fact]
    public void Une_liste_d_autorisation_n_est_jamais_bloquee()
    {
        WriteGz("ydxerpxkpcfqjaybcssw.gz", "Org:5.6.7.0-5.6.7.255\n");
        WriteGz("nrylrfwkqpcnqfszvunb.gz", "Allow:5.6.7.0-5.6.7.255\n");
        var snapshots = BundledLists.Discover(_folder)
            .Select(s => { s.Enabled = true; return BlocklistCollector.LoadBundled(s); })
            .ToList();

        IPv4.TryParse("5.6.7.8", out uint ip);
        var database = new ThreatDatabase(snapshots);

        Assert.Equal("level1 (Bluetack)", Assert.Single(database.Match(ip)).Name);   // la liste Allow n'est pas une menace
        Assert.Equal(256UL, snapshots.Single(s => s.Source.Kind == ListKind.Allow).Ranges.AddressCount);
    }

    [Fact]
    public void Le_fichier_HOSTS_est_une_liste_de_domaines()
    {
        WriteGz("HOSTS (Bluetack) [qlprgwgdkojunfdlzsiv].hosts.gz", "127.0.0.1 localhost\n127.0.0.1 evil.example\n");
        WriteGz("autre.hosts.gz", "0.0.0.0 phish.example\n");

        var sources = BundledLists.Discover(_folder);
        Assert.All(sources, s => Assert.Equal(ListKind.Domains, s.Kind));

        var hosts = Assert.Single(sources, s => s.Name == "HOSTS (Bluetack)");
        var snapshot = BlocklistCollector.LoadBundledDomains(hosts);
        Assert.Equal(["evil.example"], snapshot.Domains);
    }

    [Fact]
    public void Le_sous_dossier_donne_la_categorie()
    {
        Directory.CreateDirectory(Path.Combine(_folder, "Pays (Europe)"));
        Directory.CreateDirectory(Path.Combine(_folder, "Divers"));
        WriteGz("ydxerpxkpcfqjaybcssw.gz", "Some Org:5.6.7.0-5.6.7.255\n");
        WriteGz(Path.Combine("Pays (Europe)", "France [fr].p2p.gz"), "France:2.0.0.0-2.15.255.255\n");
        WriteGz(Path.Combine("Divers", "ma liste.p2p.gz"), "X:1.1.1.1-1.1.1.1\n");

        var sources = BundledLists.Discover(_folder);

        Assert.Equal(["level1 (Bluetack)", "ma liste", "France"], sources.Select(s => s.Name));
        var france = sources[2];
        Assert.Equal("Pays · iBlocklist (figé)", france.Category);
        Assert.Contains("« France »", france.Description);
        Assert.Equal("Divers", sources[1].Category);
        Assert.Equal(1u << 20, BlocklistCollector.LoadBundled(france).Ranges.AddressCount);
    }

    [Fact]
    public void Dossier_absent_aucune_liste()
    {
        Assert.Empty(BundledLists.Discover(Path.Combine(_folder, "inexistant")));
    }
}
