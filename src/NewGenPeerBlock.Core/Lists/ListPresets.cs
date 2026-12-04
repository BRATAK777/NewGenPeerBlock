namespace NewGenPeerBlock.Core.Lists;

/// <summary>
/// Un profil : un ensemble de listes cochées d'un coup (listes d'IP et de domaines),
/// comme l'assistant de premier lancement de PeerBlock (« bloquer le P2P », « bloquer la pub »…).
/// </summary>
/// <param name="Lists">
/// Identifiants des listes : celui d'une source (« spamhaus-drop », « hagezi-tif-mini »), ou pour une liste
/// iBlocklist livrée avec le logiciel, son identifiant iBlocklist de 20 lettres, présent dans le nom du fichier.
/// </param>
/// <param name="Warning">Prévenir avant d'appliquer (faux positifs, gros volume…), ou null.</param>
public sealed record ListPreset(string Name, string Description, IReadOnlyList<string> Lists, string? Warning = null)
{
    public bool Includes(BlocklistSource source) =>
        Lists.Any(key => source.Id == key
                         || source.IsBundled && IsIBlocklistId(key) && source.Id.Contains(key, StringComparison.Ordinal));

    /// <summary>
    /// Identifiant iBlocklist : 20 lettres minuscules. Seul lui est cherché dans le nom du fichier,
    /// sinon « dshield » reconnaîtrait aussi la vieille copie « dshield (Bluetack) ».
    /// </summary>
    public static bool IsIBlocklistId(string key) => key.Length == 20 && key.All(char.IsAsciiLetterLower);

    /// <summary>Le profil correspond exactement aux listes cochées.</summary>
    public bool Matches(IEnumerable<BlocklistSource> sources) => sources.All(s => s.Enabled == Includes(s));

    public override string ToString() => Name;
}

public static class ListPresets
{
    // Listes iBlocklist livrées dans le dossier "lists" (identifiants iBlocklist).
    private const string Level1 = "ydxerpxkpcfqjaybcssw", Level2 = "gyisgnzbhppbvsphucsw", Level3 = "uwnukjqktoggdknzrhgh";
    private const string BadPeers = "cwworuawihqvocglcoss", AntiInfringement = "srzondksmjuwsvmgdbhi";
    private const string Government = "lakuncfhfhgiqghqxjzi", UsGovernment = "chykyvyiwrfszbqynhnd";
    private const string P2PAllow = "nrylrfwkqpcnqfszvunb";
    private const string Ads = "dgxtneitpuvgqqcpfulq", AdServers = "zhogegszwduurnvsyhdf", AdsAndTrackers = "fruzekpkpzlmzozmuuhx";
    private const string Spyware = "llvtlsjyoyiczbkjsxpf", Pornography = "nndhjdnpxvydcupzaann", Pedophiles = "dufcxgnbjsdwmwctgfuj";
    private const string ProxiesSquid = "xafnpguypyaewkmuugbd", ProxyBluetack = "xoebmbyexwuiogmbyprb";

    /// <summary>Le socle de tous les profils de protection : les listes les plus fiables, peu de faux positifs.</summary>
    private static readonly string[] Security =
        ["spamhaus-drop", "spamhaus-dropv6", "dshield", "feodo", "ipsum", "et-compromised", "hagezi-tif-mini"];

    private static readonly string[] Attackers = ["cins", "blocklist-de", "greensnow", "firehol-level2"];

    public static IReadOnlyList<ListPreset> All { get; } =
    [
        new("Sécurité (recommandé)",
            "Réseaux criminels, serveurs de botnets, machines compromises et domaines malveillants. " +
            "Les listes les plus fiables : très peu de faux positifs.",
            Security),

        new("Sécurité renforcée",
            "Sécurité, plus les machines vues en train d'attaquer (CINS, blocklist.de, GreenSnow, FireHOL 2) " +
            "et les sites de phishing (Phishing Army).",
            [.. Security, .. Attackers, "phishing-army"]),

        new("Serveur exposé",
            "Sécurité renforcée, plus ipblocklist.fr (un million d'IP d'attaquants, mise à jour chaque heure). " +
            "Pour une machine qui accepte des connexions entrantes (SSH, bureau à distance, site web).",
            [.. Security, .. Attackers, "ipblocklist-fr-ip", "phishing-army"],
            "ipblocklist.fr crée environ 2 000 règles pare-feu : l'écriture des règles prend plus de temps."),

        new("Jeux en ligne",
            "Le strict minimum : réseaux détournés par des criminels (Spamhaus) et serveurs de botnets (Feodo). " +
            "Aucun risque de couper un serveur de jeu ou un joueur.",
            ["spamhaus-drop", "spamhaus-dropv6", "feodo", "hagezi-tif-mini"]),

        new("P2P",
            "Sécurité, plus les listes anti-P2P de l'ancien PeerBlock : organisations anti-piratage (level1, " +
            "Anti-Infringement), gouvernements, mauvais pairs (badpeers). La liste « P2P Allow » garde " +
            "les plages connues pour être sûres.",
            [.. Security, Level1, BadPeers, AntiInfringement, Government, UsGovernment, P2PAllow],
            "Les listes anti-P2P sont figées (Bluetack a arrêté en 2013) et bloquent très large (environ 21 % des " +
            "adresses IPv4 d'Internet), avec des " +
            "entreprises et des hébergeurs entiers : attends-toi à des sites ou jeux coupés."),

        new("Tor et proxys",
            "Sécurité, plus les sorties du réseau Tor (liste officielle du projet Tor, à jour) et les proxys " +
            "publics connus. Empêche les connexions anonymisées vers ou depuis ce PC.",
            [.. Security, "tor-exits", ProxiesSquid, ProxyBluetack],
            "Les listes de proxys sont figées : des adresses ont pu changer de propriétaire depuis."),

        new("Anti-pub / pistage",
            "Sécurité, plus les serveurs de publicité et de pistage, par adresse IP (Bluetack, Yoyo, Squidblacklist) " +
            "et par nom de domaine (StevenBlack).",
            [.. Security, Ads, AdServers, AdsAndTrackers, "stevenblack"],
            "Les régies publicitaires partagent souvent leurs adresses avec des CDN : certains sites peuvent mal " +
            "s'afficher. Le blocage par domaine (onglet Domaines) est le plus précis."),

        new("Contrôle parental",
            "Sécurité, plus les sites pour adultes (Squidblacklist) et les plages signalées « Pedophiles » " +
            "par iBlocklist.",
            [.. Security, Pornography, Pedophiles],
            "Listes figées : un bloqueur par adresse IP rate beaucoup de sites. Un DNS familial " +
            "(Cloudflare 1.1.1.3, CleanBrowsing) complète bien ce profil."),

        new("PeerBlock (listes d'origine)",
            "La configuration d'origine de PeerBlock, seule : level1 (organisations anti-P2P), level2, level3, " +
            "publicités (ads) et logiciels espions (spyware), les listes Bluetack figées depuis 2013. " +
            "Pour comparer avec les profils actuels.",
            [Level1, Level2, Level3, Ads, Spyware],
            "Environ 28 % des adresses IPv4 d'Internet bloquées (le garde-fou le signalera), avec des hébergeurs et " +
            "des entreprises entières, et aucune protection contre les menaces actuelles (aucune liste à jour)."),

        new("Russie et Biélorussie",
            "Sécurité, plus toutes les adresses IPv4 et IPv6 attribuées à la Russie et à la Biélorussie (registres " +
            "Internet, à jour chaque jour). Géoblocage courant en entreprise.",
            [.. Security, "geo-ru", "geo-by"],
            "Environ 47 millions d'adresses IPv4 (1,4 % d'Internet, le garde-fou le signalera) et 2 200 réseaux IPv6 : " +
            "tous les sites et serveurs de ces deux pays deviennent injoignables, dans les deux sens. Ce n'est pas une " +
            "protection complète : les attaquants passent souvent par des serveurs loués dans d'autres pays."),

        new("Vie privée / télémétrie",
            "Sécurité, plus la télémétrie de Windows et d'Office et les pisteurs (mesure d'audience, google-analytics…), " +
            "bloqués par nom de domaine (HaGeZi).",
            [.. Security, "hagezi-winoffice", "hagezi-pro-mini"],
            "Le blocage par domaine passe par le filtre DNS intégré, lancé en même temps que le pare-feu. " +
            "Windows Update, Defender et la connexion Microsoft restent joignables (vérifié)."),
    ];
}
