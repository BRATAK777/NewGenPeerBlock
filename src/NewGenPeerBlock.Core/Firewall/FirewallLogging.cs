using System.Text.Json;

namespace NewGenPeerBlock.Core.Firewall;

/// <summary>
/// L'enregistrement des paquets refusés par le pare-feu Windows (fichier <c>pfirewall.log</c>), éteint par défaut.
/// Allumé avec la protection, pour le journal des paquets bloqués ; remis comme avant avec elle.
///
/// Seul le réglage « Enregistrer les paquets ignorés » (LogBlocked) de chaque profil (Domaine, Privé, Public)
/// est changé : ni le nom du fichier, ni sa taille. Les valeurs d'origine sont gardées dans un fichier
/// tant que l'enregistrement est allumé par nous : son existence veut dire « à remettre ».
/// Droits administrateur nécessaires.
/// </summary>
public sealed class FirewallLogging
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly string _backupFile;

    public FirewallLogging(string backupFile) => _backupFile = backupFile;

    /// <summary>Réglage d'un profil : son nom, LogBlocked (True, False ou NotConfigured) et son fichier journal.</summary>
    public sealed record ProfileLogging(string Name, string LogBlocked, string LogFileName);

    /// <summary>L'enregistrement a été allumé par NewGenPeerBlock et n'a pas encore été remis.</summary>
    public bool IsEnabledByUs => File.Exists(_backupFile);

    /// <summary>Allume l'enregistrement des paquets refusés sur les trois profils, après avoir gardé les réglages d'origine.</summary>
    public void Enable()
    {
        if (!IsEnabledByUs)
        {
            var original = ReadProfiles();
            Directory.CreateDirectory(Path.GetDirectoryName(_backupFile)!);
            File.WriteAllText(_backupFile, JsonSerializer.Serialize(original, JsonOptions));
        }
        PowerShellScript.Run("Set-NetFirewallProfile -All -LogBlocked True", "allumer le journal du pare-feu");
    }

    /// <summary>Remet le réglage d'origine de chaque profil, puis oublie la sauvegarde.</summary>
    public void Restore()
    {
        if (!IsEnabledByUs) return;
        var original = ReadBackup();
        if (original.Count > 0)
            PowerShellScript.Run(string.Concat(original.Select(p =>
                    $"Set-NetFirewallProfile -Name {PowerShellScript.Quote(p.Name)} -LogBlocked {AllowedValue(p.LogBlocked)}\n")),
                "remettre le journal du pare-feu");
        File.Delete(_backupFile);
    }

    /// <summary>Les fichiers journaux des trois profils (souvent le même), chemins développés (%systemroot%…).</summary>
    public static IReadOnlyList<string> LogFiles() =>
        ReadProfiles().Select(p => Environment.ExpandEnvironmentVariables(p.LogFileName))
            .Where(f => f.Length > 0 && !f.Equals("NotConfigured", StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

    /// <summary>Le fichier journal par défaut de Windows.</summary>
    public static string DefaultLogFile =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "LogFiles", "Firewall", "pfirewall.log");

    private static List<ProfileLogging> ReadProfiles()
    {
        string json = PowerShellScript.Run(
            "Get-NetFirewallProfile | ForEach-Object { [pscustomobject]@{ Name = $_.Name; LogBlocked = $_.LogBlocked.ToString(); LogFileName = $_.LogFileName } } | ConvertTo-Json -Compress",
            "lire les réglages du pare-feu");
        return ParseProfiles(json);
    }

    /// <summary>La sortie JSON de PowerShell : un objet seul, ou un tableau.</summary>
    public static List<ProfileLogging> ParseProfiles(string json)
    {
        json = json.Trim();
        if (json.Length == 0) return [];
        return json.StartsWith('[')
            ? JsonSerializer.Deserialize<List<ProfileLogging>>(json) ?? []
            : [JsonSerializer.Deserialize<ProfileLogging>(json)!];
    }

    private List<ProfileLogging> ReadBackup()
    {
        try
        {
            return JsonSerializer.Deserialize<List<ProfileLogging>>(File.ReadAllText(_backupFile)) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    /// <summary>Seules ces trois valeurs sont acceptées par Set-NetFirewallProfile (et rien d'autre ne finit dans le script).</summary>
    private static string AllowedValue(string value) =>
        value.Equals("True", StringComparison.OrdinalIgnoreCase) ? "True"
        : value.Equals("NotConfigured", StringComparison.OrdinalIgnoreCase) ? "NotConfigured"
        : "False";
}
