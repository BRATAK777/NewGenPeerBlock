using System.Text.Json;

namespace NewGenPeerBlock.Core.Settings;

/// <summary>Emplacements des fichiers de l'application, dans %LocalAppData%\NewGenPeerBlock.</summary>
public static class AppPaths
{
    public static string DataDirectory { get; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NewGenPeerBlock");

    public static string CacheDirectory => Path.Combine(DataDirectory, "cache");
    public static string SettingsFile => Path.Combine(DataDirectory, "settings.json");
    public static string DetectionLogFile => Path.Combine(DataDirectory, "detections.csv");

    /// <summary>Les compteurs du tableau de bord, gardés d'un lancement à l'autre.</summary>
    public static string StatsFile => Path.Combine(DataDirectory, "statistiques.json");

    /// <summary>Copie du fichier hosts d'origine, faite avant la première modification.</summary>
    public static string HostsBackupFile => Path.Combine(DataDirectory, "hosts.backup");

    /// <summary>Réglages DNS d'origine des cartes réseau, gardés tant que le filtre DNS est en place.</summary>
    public static string DnsBackupFile => Path.Combine(DataDirectory, "dns-origine.json");

    /// <summary>Réglages d'origine du journal du pare-feu, gardés tant que NewGenPeerBlock l'a allumé.</summary>
    public static string FirewallLogBackupFile => Path.Combine(DataDirectory, "journal-pare-feu-origine.json");
}

/// <summary>Une liste personnelle : fichier importé (Url vide, contenu dans le cache) ou URL à télécharger.</summary>
public sealed class CustomListSetting
{
    public string Id { get; set; } = "";
    public string Name { get; set; } = "";
    public string Url { get; set; } = "";
    public string Origin { get; set; } = "";
}

/// <summary>Réglages de l'utilisateur, enregistrés en JSON.</summary>
public sealed class AppSettings
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    /// <summary>Id de la source → activée ou non. Une source absente garde sa valeur par défaut.</summary>
    public Dictionary<string, bool> EnabledSources { get; set; } = [];

    public List<string> Whitelist { get; set; } = [];

    /// <summary>Domaines jamais bloqués (et leurs sous-domaines), même s'ils sont dans une liste.</summary>
    public List<string> DomainWhitelist { get; set; } = [];

    /// <summary>Nombre de listes où une IP doit apparaître pour être bloquée.</summary>
    public int MinListsToBlock { get; set; } = 1;

    /// <summary>Listes ajoutées par l'utilisateur.</summary>
    public List<CustomListSetting> CustomLists { get; set; } = [];

    /// <summary>
    /// Les réglages (listes d'IP cochées, seuil, liste blanche) au moment où le pare-feu a été écrit pour la dernière fois.
    /// S'ils diffèrent des réglages actuels, des changements attendent d'être appliqués.
    /// </summary>
    public string? AppliedFirewall { get; set; }

    /// <summary>
    /// Ouvrir l'appli (dans la barre des tâches) à l'ouverture de session Windows. La protection, elle,
    /// n'est jamais activée automatiquement : c'est l'utilisateur qui clique sur « Activer la protection ».
    /// </summary>
    public bool StartWithWindows { get; set; }

    // ---- Ports autorisés (comme « Allow HTTP » de PeerBlock), voir Firewall.AllowedPorts ----

    /// <summary>Laisser passer le web (HTTP 80, HTTPS 443, QUIC) vers les adresses bloquées.</summary>
    public bool AllowWeb { get; set; }

    /// <summary>Web autorisé jusqu'à cette heure (« Autoriser le web 15 min » dans le menu de l'icône).</summary>
    public DateTime? AllowWebUntil { get; set; }

    public bool AllowFtp { get; set; }
    public bool AllowMail { get; set; }

    /// <summary>Ports personnalisés, TCP et UDP : « 27015, 3074-3075 ».</summary>
    public string CustomAllowedPorts { get; set; } = "";

    // ---- Notifications ----

    /// <summary>Notification Windows quand un paquet est bloqué ou une connexion suspecte détectée (une toutes les 15 s au plus).</summary>
    public bool ShowNotifications { get; set; } = true;

    /// <summary>L'icône près de l'horloge clignote quand un paquet est bloqué.</summary>
    public bool BlinkTrayIcon { get; set; } = true;

    // ---- Historique et mises à jour ----

    /// <summary>Les détections plus vieilles sont effacées de detections.csv. 0 : tout garder.</summary>
    public int HistoryDays { get; set; } = 30;

    /// <summary>Une liste plus vieille est retéléchargée (au démarrage et pendant que l'appli tourne). 0 : à la main seulement.</summary>
    public int UpdateIntervalHours { get; set; } = 12;

    /// <summary>Mettre à jour les listes trop vieilles dès l'ouverture de l'appli.</summary>
    public bool UpdateAtStartup { get; set; } = true;

    // ---- Fenêtre ----

    /// <summary>Ouvrir l'appli directement dans la barre des tâches, sans fenêtre.</summary>
    public bool StartHidden { get; set; }

    /// <summary>La fenêtre reste au-dessus des autres.</summary>
    public bool AlwaysOnTop { get; set; }

    // ---- DNS chiffré (voir Dns.EncryptedDns) ----

    /// <summary>Service DoH auquel le filtre DNS pose ses questions (« cloudflare »…). Vide : en clair, au DNS de la box.</summary>
    public string EncryptedDnsProvider { get; set; } = "";

    /// <summary>Répondre « n'existe pas » au domaine témoin de Firefox, pour qu'il garde le filtre au lieu de son propre DoH.</summary>
    public bool BlockFirefoxDoh { get; set; } = true;

    // ---- Programmes privés d'Internet (voir Firewall.ProgramRules) ----

    public List<Firewall.ProgramBlockSetting> BlockedPrograms { get; set; } = [];

    // ---- Coupe-circuit VPN (voir Firewall.VpnKillSwitch) ----

    /// <summary>Nom de la carte réseau du VPN dans Windows (« Mullvad », « ProtonVPN », « wg0 »…).</summary>
    public string KillSwitchAdapter { get; set; } = "";

    /// <summary>Serveurs VPN laissés joignables pour la reconnexion : adresses IP ou noms, séparés par des virgules.</summary>
    public string KillSwitchServers { get; set; } = "";

    /// <summary>Les adresses des serveurs, résolues au moment de l'activation (quand le VPN tombe, le DNS peut ne plus répondre).</summary>
    public List<string> KillSwitchServerAddresses { get; set; } = [];

    /// <summary>Laisser passer le réseau local (box, imprimante, NAS) quand le VPN est coupé.</summary>
    public bool KillSwitchAllowLan { get; set; } = true;

    /// <summary>Une liste est-elle assez vieille pour être retéléchargée toute seule ?</summary>
    public bool IsOutdated(DateTime? lastUpdated, DateTime now) =>
        lastUpdated is null || (UpdateIntervalHours > 0 && now - lastUpdated > TimeSpan.FromHours(UpdateIntervalHours));

    public static AppSettings Load(string path)
    {
        try
        {
            if (File.Exists(path))
                return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path)) ?? new AppSettings();
        }
        catch (JsonException)
        {
            // Fichier corrompu : on repart des réglages par défaut plutôt que de planter.
        }
        return new AppSettings();
    }

    public void Save(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, JsonSerializer.Serialize(this, JsonOptions));
    }
}
