namespace NewGenPeerBlock.Core.Lists;

/// <summary>Une source de threat intelligence téléchargeable.</summary>
public sealed class BlocklistSource
{
    public required string Id { get; init; }
    public required string Name { get; init; }
    public required string Url { get; init; }

    /// <summary>Adresses supplémentaires téléchargées et fusionnées avec <see cref="Url"/> (ex. la version IPv6).</summary>
    public IReadOnlyList<string> ExtraUrls { get; init; } = [];

    public IEnumerable<string> AllUrls => new[] { Url }.Concat(ExtraUrls);
    public required string Category { get; init; }
    public string Description { get; init; } = "";

    /// <summary>Score minimal pour garder une entrée (utile pour IPsum).</summary>
    public int MinScore { get; init; } = 1;

    public bool EnabledByDefault { get; init; }

    /// <summary>Liste ajoutée par l'utilisateur (fichier importé ou URL), donc supprimable.</summary>
    public bool IsCustom { get; init; }

    /// <summary>Fichier importé ou livré : pas d'URL, donc rien à retélécharger.</summary>
    public bool IsLocalFile => string.IsNullOrEmpty(Url);

    /// <summary>Liste livrée avec le logiciel (dossier "lists") : lue directement dans ce fichier.</summary>
    public string? FilePath { get; init; }

    public bool IsBundled => FilePath is not null;

    /// <summary>Liste de blocage, ou liste d'autorisation qui vient compléter la liste blanche.</summary>
    public ListKind Kind { get; init; } = ListKind.Block;

    /// <summary>
    /// Filtre volontaire (pays, organisation, FAI) : un choix de l'utilisateur, pas un signalement.
    /// Bloqué dès qu'il est coché, le seuil ne s'applique pas.
    /// </summary>
    public bool IsFilter { get; init; }

    /// <summary>
    /// Source d'origine des données. Les listes d'une même famille (ex. Spamhaus DROP et DROPv6)
    /// ne comptent qu'une fois dans le seuil. Par défaut, chaque liste est sa propre famille.
    /// </summary>
    public string? Family { get; init; }

    public string FamilyKey => Family ?? Id;

    /// <summary>
    /// Pour un agrégat (IPsum, FireHOL, ipblocklist.fr) : les familles qu'il reprend. Là où l'une d'elles
    /// signale aussi l'IP, l'agrégat n'est pas une preuve de plus : il ne compte pas dans le seuil.
    /// </summary>
    public IReadOnlyList<string> Includes { get; init; } = [];

    /// <summary>Activée par l'utilisateur. Lue depuis plusieurs threads : un bool suffit.</summary>
    public bool Enabled { get; set; }
}

/// <summary>
/// Les sources gratuites et maintenues proposées par défaut.
/// Ce sont des listes de threat intel, pas les vieilles listes "anti-P2P"
/// de PeerBlock (Bluetack, I-Blocklist) qui ne sont plus mises à jour.
/// Vérifier les conditions d'utilisation de chaque source avant un usage commercial.
/// </summary>
public static class DefaultSources
{
    /// <summary>
    /// ipblocklist.fr contient 81 à 100 % de ces listes (mesure du 03/12/2026) : là où l'une d'elles
    /// signale aussi l'IP, ipblocklist.fr n'ajoute pas de preuve indépendante.
    /// </summary>
    private static readonly string[] IpblocklistFrIncludes =
        ["ipsum", "firehol", "dshield", "et-compromised", "cins", "blocklist-de", "greensnow", "tor-exits"];

    public static IReadOnlyList<BlocklistSource> Create() =>
    [
        new()
        {
            Id = "spamhaus-drop",
            Family = "spamhaus",
            Name = "Spamhaus DROP",
            Url = "https://www.spamhaus.org/drop/drop.txt",
            Category = "Réseaux criminels",
            Description = "Réseaux détournés ou contrôlés par des criminels. Très peu de faux positifs.",
            EnabledByDefault = true,
        },
        new()
        {
            Id = "spamhaus-dropv6",
            Family = "spamhaus",
            Name = "Spamhaus DROPv6",
            Url = "https://www.spamhaus.org/drop/dropv6.txt",
            Category = "Réseaux criminels",
            Description = "La version IPv6 de Spamhaus DROP : réseaux IPv6 détournés ou contrôlés par des criminels.",
            EnabledByDefault = true,
        },
        new()
        {
            Id = "dshield",
            Name = "DShield Top 20 (SANS ISC)",
            Url = "https://feeds.dshield.org/block.txt",
            Category = "Attaquants actifs",
            Description = "Les 20 réseaux /24 qui ont le plus attaqué les capteurs du SANS Internet Storm Center ces 3 derniers jours.",
            EnabledByDefault = true,
        },
        new()
        {
            Id = "feodo",
            Name = "abuse.ch Feodo Tracker",
            Url = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
            Category = "Serveurs C2 de botnets",
            Description = "Serveurs de commande de botnets (Dridex, Emotet, QakBot…).",
            EnabledByDefault = true,
        },
        new()
        {
            Id = "ipsum",
            Includes = ["dshield", "et-compromised", "cins", "blocklist-de", "greensnow"],
            Name = "IPsum (score ≥ 3)",
            Url = "https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
            Category = "Agrégat multi-sources",
            Description = "IP citées par au moins 3 listes publiques. Mise à jour quotidienne.",
            MinScore = 3,
            EnabledByDefault = true,
        },
        new()
        {
            Id = "et-compromised",
            Name = "Emerging Threats",
            Url = "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
            Category = "IP compromises",
            Description = "Machines compromises connues (Proofpoint Emerging Threats).",
            EnabledByDefault = true,
        },
        new()
        {
            Id = "ipblocklist-fr-ip",
            Family = "ipblocklist-fr",
            Includes = IpblocklistFrIncludes,
            Name = "ipblocklist.fr (IP seules)",
            Url = "https://ipblocklist.fr/ipblocklist_no_cidr.txt",
            Category = "Agrégat français",
            Description = "Plus d'un million d'IP vues par un réseau de détection français, régénérée chaque heure. " +
                          "Très volumineuse (environ 2 000 règles pare-feu). Agrégat : elle reprend IPsum, FireHOL, CINS, " +
                          "blocklist.de… et ne compte pas en plus de ces listes dans le seuil.",
        },
        new()
        {
            Id = "ipblocklist-fr-full",
            Family = "ipblocklist-fr",
            Includes = IpblocklistFrIncludes,
            Name = "ipblocklist.fr (complète, avec CIDR)",
            Url = "https://ipblocklist.fr/ipblocklist.txt",
            Category = "Agrégat français",
            Description = "Ajoute 52 000 plages CIDR, dont des blocs /12 entiers d'Amazon AWS et de Google Cloud " +
                          "(un million d'adresses chacun) : gros risque de faux positifs, comme l'ancien PeerBlock.",
        },
        new()
        {
            Id = "cins",
            Name = "CINS Army",
            Url = "https://cinsscore.com/list/ci-badguys.txt",
            Category = "Attaquants actifs",
            Description = "IP vues en train d'attaquer les capteurs de CINS.",
        },
        new()
        {
            Id = "blocklist-de",
            Name = "blocklist.de",
            Url = "https://lists.blocklist.de/lists/all.txt",
            Category = "Brute-force",
            Description = "Attaques SSH, mail, FTP, web signalées dans les 48 dernières heures.",
        },
        new()
        {
            Id = "greensnow",
            Name = "GreenSnow",
            Url = "https://blocklist.greensnow.co/greensnow.txt",
            Category = "Brute-force",
            Description = "IP vues en train de scanner ou de forcer des mots de passe (SSH, FTP, mail…) par le réseau GreenSnow.",
        },
        new()
        {
            Id = "firehol-level2",
            Family = "firehol",
            Includes = ["blocklist-de", "dshield", "greensnow"],
            Name = "FireHOL niveau 2",
            Url = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset",
            Category = "Agrégat",
            Description = "Attaques des dernières 48 h (blocklist.de, DShield, GreenSnow…) agrégées par FireHOL. Change très vite.",
        },
        new()
        {
            Id = "firehol-level1",
            Family = "firehol",
            Includes = ["spamhaus", "dshield", "feodo"],
            Name = "FireHOL niveau 1",
            Url = "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
            Category = "Agrégat",
            Description = "Agrégat prudent de FireHOL. Contient des réseaux privés, retirés par la liste blanche.",
        },
        new()
        {
            Id = "naunter-bt",
            Family = "anciennes-p2p",
            Name = "BT_BlockLists (Naunter)",
            Url = "https://github.com/Naunter/BT_BlockLists/raw/master/bt_blocklists.gz",
            Category = "Anti-P2P (historique)",
            Description = "Les anciennes listes PeerBlock / iBlocklist recompilées pour Transmission. Projet plus maintenu " +
                          "activement (régénéré par un robot). Bloque des hôpitaux, banques, partis… : à garder pour comparer.",
        },
        new()
        {
            Id = "wael-p2p",
            Family = "anciennes-p2p",
            Name = "Wael's Best P2P Blocklist",
            Url = "https://github.com/waelisa/Best-blocklist/raw/main/wael.list.p2p.zip",
            Category = "Anti-P2P (historique)",
            Description = "Agrégat P2P « allégé » (Naunter, iBlocklist…) qui retire des plages de seedbox. " +
                          "Format P2P zippé, mis à jour à la main.",
        },
        new()
        {
            Id = "tor-exits",
            Name = "Nœuds de sortie Tor",
            Url = "https://check.torproject.org/torbulkexitlist",
            Category = "Anonymisation",
            Description = "Liste officielle du projet Tor. Pas malveillant en soi : à activer selon la politique.",
        },
    ];
}

/// <summary>
/// Listes de noms de domaine proposées par défaut (blocage via le fichier hosts).
/// Elles complètent le blocage par IP : un site malveillant change souvent d'IP,
/// mais garde son nom de domaine plus longtemps.
/// </summary>
public static class DefaultDomainSources
{
    public static IReadOnlyList<BlocklistSource> Create() =>
    [
        new()
        {
            Id = "hagezi-tif-mini",
            Name = "HaGeZi Threat Intelligence (mini)",
            Url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.mini-onlydomains.txt",
            Category = "Domaines malveillants",
            Description = "Malware, phishing, arnaques et C2 récemment actifs, agrégés depuis des dizaines de sources. " +
                          "Version « mini » : peu de faux positifs. Mise à jour plusieurs fois par jour.",
            Kind = ListKind.Domains,
            EnabledByDefault = true,
        },
        new()
        {
            Id = "phishing-army",
            Name = "Phishing Army",
            Url = "https://phishing.army/download/phishing_army_blocklist.txt",
            Category = "Domaines de phishing",
            Description = "Domaines de phishing (PhishTank, OpenPhish, CERT Polska…), mise à jour toutes les 6 heures.",
            Kind = ListKind.Domains,
        },
        new()
        {
            Id = "stevenblack",
            Name = "StevenBlack hosts (pubs + malware)",
            Url = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            Category = "Publicités et pisteurs",
            Description = "Le fichier hosts le plus connu : publicités, pisteurs et malware. Peut casser certains sites.",
            Kind = ListKind.Domains,
        },
        new()
        {
            Id = "blocklistproject-tiktok",
            Name = "TikTok (The Block List Project)",
            Url = "https://blocklistproject.github.io/Lists/tiktok.txt",
            Category = "Réseaux sociaux",
            Description = "Environ 3 700 noms de domaine de TikTok (site, vidéos, API de l'appli). Nécessaire pour bloquer TikTok : " +
                          "en Europe, il est servi par le réseau Akamai, pas par les adresses de ByteDance.",
            Kind = ListKind.Domains,
        },
        new()
        {
            Id = "hagezi-winoffice",
            Name = "HaGeZi télémétrie Windows / Office",
            Url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.winoffice-onlydomains.txt",
            Category = "Vie privée",
            Description = "Les serveurs de télémétrie de Windows et d'Office (environ 400 domaines). Testé le 03/12/2026 : " +
                          "Windows Update, Defender, la connexion Microsoft, Teams et le Store restent joignables.",
            Kind = ListKind.Domains,
        },
        new()
        {
            Id = "hagezi-pro-mini",
            Name = "HaGeZi Pro (mini)",
            Url = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro.mini-onlydomains.txt",
            Category = "Vie privée",
            Description = "Pisteurs, mesure d'audience et publicités (environ 100 000 domaines, dont google-analytics.com). " +
                          "Version « mini » : les domaines les plus vus, peu de sites cassés.",
            Kind = ListKind.Domains,
        },
    ];
}
