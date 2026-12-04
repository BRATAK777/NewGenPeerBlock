using System.Text.RegularExpressions;

namespace NewGenPeerBlock.Core.Lists;

/// <summary>Ce que contient une liste, pour savoir quoi en faire.</summary>
public enum ListKind
{
    /// <summary>Adresses à bloquer.</summary>
    Block,

    /// <summary>Adresses à toujours autoriser (ex. "P2P Allow", "exclusions") : ajoutées à la liste blanche.</summary>
    Allow,

    /// <summary>Noms de domaine (format hosts ou un domaine par ligne) : bloqués via le fichier hosts.</summary>
    Domains,
}

/// <summary>
/// Listes livrées avec le logiciel : chaque fichier déposé dans le dossier
/// "lists" (à côté de l'exe) devient une source, sans téléchargement.
///
/// Les fichiers téléchargés sur iBlocklist portent l'identifiant de la liste
/// comme nom (ex. ydxerpxkpcfqjaybcssw.gz = level1) : le catalogue ci-dessous
/// redonne un nom lisible, l'auteur et une catégorie à chaque identifiant.
/// Ces identifiants sont publics (page iblocklist.com/lists), aucun identifiant
/// d'abonné n'est stocké ici.
/// </summary>
public static class BundledLists
{
    public const string FolderName = "lists";

    private static readonly string[] Extensions = [".gz", ".zip", ".p2p", ".txt", ".dat", ".netset", ".ipset", ".cidr", ".hosts"];

    private sealed record CatalogEntry(string Name, string Author, string Category, ListKind Kind = ListKind.Block);

    private const string Threat = "Menaces (iBlocklist)";
    private const string P2P = "Anti-P2P (historique)";
    private const string Content = "Filtrage de contenu";
    private const string Reserved = "Réseaux réservés (sans effet)";
    private const string Allow = "Autorisation";
    private const string DomainCategory = "Domaines (iBlocklist)";

    /// <summary>Identifiant iBlocklist → description (relevé sur iblocklist.com/lists le 03/12/2026).</summary>
    private static readonly Dictionary<string, CatalogEntry> IBlocklistCatalog = new()
    {
        ["srzondksmjuwsvmgdbhi"] = new("Anti-Infringement", "I-Blocklist", P2P),
        ["lakuncfhfhgiqghqxjzi"] = new("Government", "I-Blocklist", P2P),
        ["nrylrfwkqpcnqfszvunb"] = new("P2P Allow", "I-Blocklist", Allow, ListKind.Allow),
        ["rynxmrknfjysesjtjlxy"] = new("Spammers", "I-Blocklist", Threat),
        ["dufcxgnbjsdwmwctgfuj"] = new("Pedophiles", "I-Blocklist", Content),
        ["chykyvyiwrfszbqynhnd"] = new("US Government Blacklist", "Squidblacklist", P2P),
        ["tkyphgqwfqmawathcozn"] = new("Prime", "Squidblacklist", Content),
        ["ffxgwdvcgelinvypvhuz"] = new("Malicious", "Squidblacklist", Threat),
        ["gzuamdjmitutrcvsmuwv"] = new("Piracy Related", "Squidblacklist", Content),
        ["nndhjdnpxvydcupzaann"] = new("Pornography", "Squidblacklist", Content),
        ["fruzekpkpzlmzozmuuhx"] = new("Ads and Trackers", "Squidblacklist", Content),
        ["xafnpguypyaewkmuugbd"] = new("Proxies", "Squidblacklist", Threat),
        ["ydxerpxkpcfqjaybcssw"] = new("level1", "Bluetack", P2P),
        ["gyisgnzbhppbvsphucsw"] = new("level2", "Bluetack", P2P),
        ["uwnukjqktoggdknzrhgh"] = new("level3", "Bluetack", P2P),
        ["imlmncgrkbnacgcwfjvh"] = new("edu", "Bluetack", P2P),
        ["plkehquoahljmyxjixpu"] = new("rangetest", "Bluetack", P2P),
        ["gihxqmhyunbxhbmgqrla"] = new("bogon", "Bluetack", Reserved),
        ["dgxtneitpuvgqqcpfulq"] = new("ads", "Bluetack", Content),
        ["llvtlsjyoyiczbkjsxpf"] = new("spyware", "Bluetack", Threat),
        ["xoebmbyexwuiogmbyprb"] = new("proxy", "Bluetack", Threat),
        ["cwworuawihqvocglcoss"] = new("badpeers", "Bluetack", P2P),
        ["xshktygkujudfnjfioro"] = new("Microsoft", "Bluetack", P2P),
        ["mcvxsnihddgutbjfbghy"] = new("spider", "Bluetack", Content),
        ["usrcshglbiilevmyfhse"] = new("hijacked", "Bluetack", Threat),
        ["xpbqleszmajjesnzddhv"] = new("dshield", "Bluetack", Threat),
        ["ficutxiwawokxlcyoeye"] = new("forumspam", "Bluetack", Threat),
        ["ghlzqtqxnzctvvajwwag"] = new("webexploit", "Bluetack", Threat),
        ["bcoepfyewziejvcqyhqo"] = new("iana-reserved", "Bluetack", Reserved),
        ["cslpybexmxyuacbyuvib"] = new("iana-private", "Bluetack", Reserved),
        ["pwqnlynprfgtjbgqoizj"] = new("iana-multicast", "Bluetack", Reserved),
        ["jhaoawihmfxgnvmaqffp"] = new("fornonlancomputers", "Bluetack", Reserved),
        ["mtxmiireqmjzazcsoiem"] = new("exclusions", "Bluetack", Allow, ListKind.Allow),
        ["zbdlwrqkabxbcppvrnos"] = new("DROP", "Spamhaus (via iBlocklist)", Threat),
        ["npkuuhuxcsllnhoamkvm"] = new("CINS Army", "CINSscore (via iBlocklist)", Threat),
        ["pbqcylkejciyhmwttify"] = new("malc0de", "malc0de", Threat),
        ["zhogegszwduurnvsyhdf"] = new("adservers", "Yoyo", Content),
        ["lujdnbasfaaixitgmxpp"] = new("bogon", "cidr-report", Reserved),
        ["czvaehmjpsnwwttrdoyl"] = new("cruzit web attacks", "CruzIT", Threat),
        // Listes de domaines (File Format : hosts)
        ["qlprgwgdkojunfdlzsiv"] = new("HOSTS", "Bluetack", DomainCategory, ListKind.Domains),
        ["cgbdjfsybgpgyjpqhsnd"] = new("malware domain list", "MalwareDomainList", DomainCategory, ListKind.Domains),
    };

    private sealed record FolderInfo(string Category, string Description);

    /// <summary>
    /// Sous-dossiers de "lists" : le dossier donne la catégorie. Ces listes ne contiennent pas
    /// des menaces mais des réseaux entiers (une entreprise, un FAI, un pays) : c'est du filtrage
    /// volontaire, comme le faisait PeerBlock.
    /// </summary>
    private static readonly Dictionary<string, FolderInfo> Folders = new(StringComparer.OrdinalIgnoreCase)
    {
        ["Organisations"] = new("Organisations · iBlocklist (figé)",
            "Plages d'adresses de « {0} » relevées par iBlocklist (copie figée, souvent incomplète : préfère " +
            "la catégorie « Organisations (à jour) »). Bloque le service entier : filtrage volontaire, pas protection."),
        ["FAI"] = new("FAI américains (iBlocklist)",
            "Plages d'adresses du fournisseur d'accès américain « {0} » : ce sont ses abonnés, pas des serveurs malveillants."),
        ["Pays (Europe)"] = new("Pays · iBlocklist (figé)",
            "Adresses IPv4 attribuées à « {0} » selon iBlocklist (copie figée du 03/12/2026, qui dérive chaque mois : " +
            "préfère la catégorie « Pays européens (à jour) »). Géoblocage : ne l'active pas pour ton propre pays."),
    };

    /// <summary>"Amazon [himxdtcxttxaaxqzgogt]" → "Amazon", "France [fr]" → "France".</summary>
    private static readonly Regex IdSuffix = new(@"\s*\[(?:[a-z]{20}|[a-z]{2})\]$", RegexOptions.Compiled);

    /// <summary>Le dossier "lists" à côté de l'exe.</summary>
    public static string DefaultFolder => Path.Combine(AppContext.BaseDirectory, FolderName);

    /// <summary>
    /// Crée une source pour chaque fichier de liste du dossier et de ses sous-dossiers
    /// (IP et domaines mélangés : voir <see cref="BlocklistSource.Kind"/>).
    /// Les fichiers du dossier racine passent avant ceux des sous-dossiers.
    /// </summary>
    public static IReadOnlyList<BlocklistSource> Discover(string folder)
    {
        if (!Directory.Exists(folder)) return [];

        return Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories)
            .Where(f => Extensions.Contains(Path.GetExtension(f), StringComparer.OrdinalIgnoreCase))
            .Select(f => (Path: f, Sub: Path.GetRelativePath(folder, Path.GetDirectoryName(f)!)))
            .OrderBy(f => f.Sub == "." ? "" : f.Sub, StringComparer.OrdinalIgnoreCase)
            .ThenBy(f => Path.GetFileName(f.Path), StringComparer.OrdinalIgnoreCase)
            .Select(f => CreateSource(f.Path, f.Sub == "." ? null : f.Sub))
            .ToList();
    }

    private static BlocklistSource CreateSource(string path, string? subFolder)
    {
        string fileName = Path.GetFileName(path);
        string baseName = StripExtensions(fileName);
        if (subFolder is not null)
        {
            // Liste rangée dans un sous-dossier : le dossier donne la catégorie, le fichier le nom.
            string name = IdSuffix.Replace(baseName, "");
            var info = Folders.GetValueOrDefault(subFolder);
            return new BlocklistSource
            {
                Id = "bundled-" + (subFolder + "-" + baseName).ToLowerInvariant(),
                Name = name,
                Url = "",
                FilePath = path,
                Category = info?.Category ?? subFolder,
                IsFilter = info is not null, // pays, organisations, FAI : choix volontaire, sans seuil
                Kind = fileName.Contains(".hosts", StringComparison.OrdinalIgnoreCase) ? ListKind.Domains : ListKind.Block,
                Description = info is null
                    ? $"Fichier {fileName} livré avec le logiciel (dossier {Path.Combine(FolderName, subFolder)})."
                    : string.Format(info.Description, name),
            };
        }

        var entry = IBlocklistCatalog.FirstOrDefault(e => baseName.Contains(e.Key, StringComparison.OrdinalIgnoreCase)).Value;
        // "xxx.hosts.gz" : liste de domaines, même si elle n'est pas dans le catalogue.
        bool hostsFile = fileName.Contains(".hosts", StringComparison.OrdinalIgnoreCase);
        var kind = entry?.Kind ?? (hostsFile ? ListKind.Domains : ListKind.Block);

        return new BlocklistSource
        {
            Id = "bundled-" + baseName.ToLowerInvariant(),
            Name = entry is null ? baseName : $"{entry.Name} ({entry.Author})",
            Url = "",
            FilePath = path,
            Category = entry?.Category ?? (kind == ListKind.Domains ? "Domaines intégrés" : "Liste intégrée"),
            Kind = kind,
            Description = entry is null
                ? $"Fichier {fileName} livré avec le logiciel (dossier {FolderName})."
                : $"{entry.Name} de {entry.Author}, téléchargée sur iBlocklist et livrée avec le logiciel ({fileName}).",
        };
    }

    /// <summary>"level1.p2p.gz" → "level1".</summary>
    private static string StripExtensions(string fileName)
    {
        string name = fileName;
        while (Extensions.Contains(Path.GetExtension(name), StringComparer.OrdinalIgnoreCase))
            name = Path.GetFileNameWithoutExtension(name);
        return name;
    }
}
