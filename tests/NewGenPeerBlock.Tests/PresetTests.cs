using NewGenPeerBlock.Core.Lists;

namespace NewGenPeerBlock.Tests;

public class PresetTests
{
    private static List<BlocklistSource> KnownSources() =>
        [.. DefaultSources.Create(), .. DefaultDomainSources.Create(), .. GeoSources.Create(), .. OrganizationSources.Create(), .. IspSources.Create()];

    /// <summary>Le dossier "lists" du dépôt (les fichiers iBlocklist ne sont pas versionnés : peut être vide).</summary>
    private static string? RepoListsFolder()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
            if (File.Exists(Path.Combine(dir.FullName, "lists", "README.md")))
                return Path.Combine(dir.FullName, "lists");
        return null;
    }

    [Fact]
    public void Every_preset_names_lists_that_exist()
    {
        var ids = KnownSources().Select(s => s.Id).ToHashSet();
        var bundled = RepoListsFolder() is { } folder ? BundledLists.Discover(folder) : [];

        Assert.Equal(ListPresets.All.Count, ListPresets.All.Select(p => p.Name).Distinct().Count());
        foreach (var preset in ListPresets.All)
            foreach (string key in preset.Lists)
            {
                if (!ListPreset.IsIBlocklistId(key)) Assert.Contains(key, ids);
                else if (bundled.Count > 0) Assert.Single(bundled, s => s.Id.Contains(key)); // fichier livré présent
            }
    }

    [Fact]
    public void Recognises_the_current_profile()
    {
        var sources = KnownSources();
        var security = ListPresets.All[0];
        foreach (var s in sources) s.Enabled = security.Includes(s);

        Assert.True(security.Matches(sources));
        Assert.False(ListPresets.All.Single(p => p.Name == "Jeux en ligne").Matches(sources));

        sources.Single(s => s.Id == "geo-fr").Enabled = true; // une case changée à la main : plus aucun profil
        Assert.DoesNotContain(ListPresets.All, p => p.Matches(sources));
    }

    [Fact]
    public void Bundled_lists_are_found_by_their_iblocklist_id()
    {
        var p2p = ListPresets.All.Single(p => p.Name.StartsWith("P2P"));
        var level1 = new BlocklistSource { Id = "bundled-level1 (bluetack) [ydxerpxkpcfqjaybcssw]", Name = "level1", Url = "", Category = "", FilePath = "x.gz" };
        var notBundled = new BlocklistSource { Id = "ma-liste-ydxerpxkpcfqjaybcssw", Name = "x", Url = "https://x", Category = "" };

        Assert.True(p2p.Includes(level1));
        Assert.False(p2p.Includes(notBundled)); // l'identifiant iBlocklist ne vaut que pour les fichiers livrés
        Assert.True(p2p.Includes(DefaultSources.Create().Single(s => s.Id == "spamhaus-drop")));

        // « dshield » désigne la liste à jour du SANS, pas la vieille copie Bluetack livrée.
        var oldDshield = new BlocklistSource { Id = "bundled-dshield (bluetack) [xpbqleszmajjesnzddhv]", Name = "dshield", Url = "", Category = "", FilePath = "x.gz" };
        Assert.False(ListPresets.All[0].Includes(oldDshield));
    }
}
