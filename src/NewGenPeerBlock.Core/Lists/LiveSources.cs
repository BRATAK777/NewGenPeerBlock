namespace NewGenPeerBlock.Core.Lists;

/// <summary>
/// Listes de pays toujours à jour, d'après ipdeny.com : les plages attribuées à chaque pays
/// par les registres Internet (RIPE, ARIN…), régénérées chaque jour, en IPv4 et en IPv6.
/// Remplacent les copies figées d'iBlocklist (déjà 3 à 7 % d'écart en décembre 2026).
/// </summary>
public static class GeoSources
{
    public const string Category = "Pays européens (à jour)";

    /// <summary>Code ISO → nom français. Europe géographique + agrégat « eu » des registres.</summary>
    private static readonly (string Code, string Name)[] Europe =
    [
        ("al", "Albanie"), ("de", "Allemagne"), ("ad", "Andorre"), ("at", "Autriche"), ("be", "Belgique"),
        ("by", "Biélorussie"), ("ba", "Bosnie-Herzégovine"), ("bg", "Bulgarie"), ("cy", "Chypre"), ("hr", "Croatie"),
        ("dk", "Danemark"), ("es", "Espagne"), ("ee", "Estonie"), ("fi", "Finlande"), ("fr", "France"),
        ("gi", "Gibraltar"), ("gr", "Grèce"), ("gg", "Guernesey"), ("hu", "Hongrie"), ("ax", "Îles Åland"),
        ("fo", "Îles Féroé"), ("ie", "Irlande"), ("is", "Islande"), ("it", "Italie"), ("je", "Jersey"),
        ("lv", "Lettonie"), ("li", "Liechtenstein"), ("lt", "Lituanie"), ("lu", "Luxembourg"), ("mk", "Macédoine du Nord"),
        ("mt", "Malte"), ("im", "Île de Man"), ("md", "Moldavie"), ("mc", "Monaco"), ("me", "Monténégro"),
        ("no", "Norvège"), ("nl", "Pays-Bas"), ("pl", "Pologne"), ("pt", "Portugal"), ("cz", "Tchéquie"),
        ("ro", "Roumanie"), ("gb", "Royaume-Uni"), ("ru", "Russie"), ("sm", "Saint-Marin"), ("rs", "Serbie"),
        ("sk", "Slovaquie"), ("si", "Slovénie"), ("se", "Suède"), ("ch", "Suisse"), ("ua", "Ukraine"),
        ("va", "Vatican"), ("eu", "Union européenne (blocs « EU » des registres)"),
    ];

    public static IReadOnlyList<BlocklistSource> Create() => Europe
        .OrderBy(c => c.Name, StringComparer.Create(new System.Globalization.CultureInfo("fr-FR"), true))
        .Select(c => new BlocklistSource
        {
            Id = "geo-" + c.Code,
            Name = c.Name,
            Url = $"https://www.ipdeny.com/ipblocks/data/aggregated/{c.Code}-aggregated.zone",
            ExtraUrls = [$"https://www.ipdeny.com/ipv6/ipaddresses/aggregated/{c.Code}-aggregated.zone"],
            Category = Category,
            IsFilter = true,
            Description = $"Toutes les adresses IPv4 et IPv6 attribuées à : {c.Name} ({c.Code.ToUpperInvariant()}), " +
                          "d'après les registres Internet (ipdeny.com, mis à jour chaque jour). Géoblocage : " +
                          "ça coupe tous les sites et serveurs du pays, ne l'active pas pour le tien.",
        })
        .ToList();
}

/// <summary>
/// Organisations toujours à jour. Deux méthodes, toutes deux plus fiables que les anciennes listes :
/// <list type="bullet">
/// <item>la liste officielle publiée par l'entreprise elle-même (Amazon, Google, Cloudflare) ;</item>
/// <item>son numéro de système autonome (AS) : RIPEstat donne toutes les plages que l'AS annonce sur Internet.</item>
/// </list>
/// Bloquer une organisation coupe tout le service (site, appli, jeux) : c'est du filtrage volontaire.
/// </summary>
public static class OrganizationSources
{
    public const string Category = "Organisations (à jour)";

    /// <summary>API RIPEstat (gratuite, sans clé) : préfixes IPv4 et IPv6 annoncés par un AS.</summary>
    public static string RipeStatUrl(int asn) =>
        $"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}&sourceapp=NewGenPeerBlock";

    public static string AsOverviewUrl(int asn) =>
        $"https://stat.ripe.net/data/as-overview/data.json?resource=AS{asn}&sourceapp=NewGenPeerBlock";

    /// <summary>"AS32934", "as 32934" ou "32934" → 32934.</summary>
    public static bool TryParseAsn(string text, out int asn)
    {
        string t = text.Trim().ToUpperInvariant().Replace(" ", "");
        if (t.StartsWith("AS")) t = t[2..];
        return int.TryParse(t, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out asn)
               && asn > 0;
    }

    public static BlocklistSource FromAsn(string id, int asn, string name, string category = Category) => new()
    {
        Id = id,
        Name = name,
        Url = RipeStatUrl(asn),
        Category = category,
        IsFilter = true,
        Description = $"Toutes les plages IPv4 et IPv6 annoncées sur Internet par l'AS{asn}, d'après RIPEstat " +
                      "(mis à jour à chaque téléchargement). Bloque le service entier.",
    };

    public static IReadOnlyList<BlocklistSource> Create() =>
    [
        Official("org-aws", "Amazon Web Services (liste officielle)", "https://ip-ranges.amazonaws.com/ip-ranges.json", [],
            "Toutes les plages d'AWS publiées par Amazon (ip-ranges.json). Énorme : une grande partie du Web est hébergée chez AWS."),
        Official("org-google", "Google (liste officielle)", "https://www.gstatic.com/ipranges/goog.json", [],
            "Toutes les plages de Google publiées par Google (goog.json) : recherche, YouTube, Gmail, Android…"),
        Official("org-cloudflare", "Cloudflare (liste officielle)", "https://www.cloudflare.com/ips-v4", ["https://www.cloudflare.com/ips-v6"],
            "Les plages publiées par Cloudflare. Attention : des millions de sites passent par Cloudflare, et 1.1.1.1 est son DNS."),
        FromAsn("org-meta", 32934, "Meta (Facebook, Instagram, WhatsApp) · AS32934"),
        FromAsn("org-microsoft", 8075, "Microsoft · AS8075"),
        FromAsn("org-apple", 714, "Apple · AS714"),
        FromAsn("org-x", 13414, "X (Twitter) · AS13414"),
        FromAsn("org-bytedance", 396986, "ByteDance (TikTok) · AS396986"),
        FromAsn("org-netflix", 2906, "Netflix · AS2906"),
        FromAsn("org-valve", 32590, "Valve (Steam) · AS32590"),
        FromAsn("org-riot", 6507, "Riot Games · AS6507"),
        FromAsn("org-github", 36459, "GitHub · AS36459"),
    ];

    private static BlocklistSource Official(string id, string name, string url, string[] extra, string description) => new()
    {
        Id = id,
        Name = name,
        Url = url,
        ExtraUrls = extra,
        Category = Category,
        IsFilter = true,
        Description = description,
    };
}

/// <summary>
/// Fournisseurs d'accès toujours à jour, par leurs numéros d'AS (RIPEstat), en IPv4 et IPv6.
/// Bloquer un FAI coupe ses abonnés (les autres utilisateurs, pairs P2P, joueurs), pas des sites :
/// c'est l'usage d'origine de PeerBlock. Un FAI a souvent plusieurs AS, hérités des rachats :
/// les listes iBlocklist figées portent encore les anciens noms (Time Warner Cable, Embarq, Sprint…).
/// </summary>
public static class IspSources
{
    public const string FrenchCategory = "FAI français (à jour)";
    public const string UsCategory = "FAI américains (à jour)";

    public static IReadOnlyList<BlocklistSource> Create() =>
    [
        Isp("isp-orange", "Orange", FrenchCategory, null, 3215),
        Isp("isp-free", "Free", FrenchCategory, null, 12322),
        Isp("isp-sfr", "SFR", FrenchCategory, null, 15557),
        Isp("isp-bouygues", "Bouygues Telecom", FrenchCategory, null, 5410),

        Isp("isp-att", "AT&T", UsCategory, null, 7018),
        Isp("isp-charter", "Charter (Spectrum)", UsCategory,
            "Comprend l'ex-Time Warner Cable et l'ex-Bright House, rachetés en 2016.",
            20115, 10796, 11351, 11426, 12271, 20001, 33363),
        Isp("isp-comcast", "Comcast (Xfinity)", UsCategory, null, 7922),
        Isp("isp-cox", "Cox Communications", UsCategory, null, 22773),
        Isp("isp-lumen", "CenturyLink (Lumen)", UsCategory,
            "Comprend l'ex-Embarq, rachetée en 2009.", 209, 2379, 22561),
        Isp("isp-optimum", "Optimum (Altice USA)", UsCategory,
            "Comprend l'ex-Cablevision et l'ex-Suddenlink.", 6128, 19108),
        Isp("isp-tmobile", "T-Mobile US", UsCategory,
            "Comprend les abonnés mobiles de l'ex-Sprint, fusionnée en 2020.", 21928),
        Isp("isp-verizon", "Verizon (fixe + mobile)", UsCategory, null, 701, 6167),
    ];

    private static BlocklistSource Isp(string id, string name, string category, string? history, params int[] asns)
    {
        string list = string.Join(", ", asns.Select(a => "AS" + a));
        return new BlocklistSource
        {
            Id = id,
            Name = asns.Length == 1 ? $"{name} · {list}" : $"{name} · {asns.Length} AS",
            Url = OrganizationSources.RipeStatUrl(asns[0]),
            ExtraUrls = asns.Skip(1).Select(OrganizationSources.RipeStatUrl).ToList(),
            Category = category,
            IsFilter = true,
            Description = $"Toutes les plages IPv4 et IPv6 annoncées par {name} ({list}), d'après RIPEstat " +
                          "(mis à jour à chaque téléchargement). " + (history is null ? "" : history + " ") +
                          "Bloque les abonnés de ce FAI (autres internautes, pairs P2P), pas des sites web : " +
                          "ne l'active pas pour ton propre FAI.",
        };
    }
}
