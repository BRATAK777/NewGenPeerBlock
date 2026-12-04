using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace NewGenPeerBlock.Core.Dns;

/// <summary>
/// Envoie les requêtes DNS de Windows au filtre (<see cref="DnsFilterServer"/>), puis remet tout comme avant.
///
/// Sur chaque carte réseau active qui a un serveur DNS, on met :
/// • en premier 127.0.0.1 (et ::1 en IPv6) : le filtre ;
/// • en second le serveur d'origine, en secours : si l'appli est fermée ou plante, Windows ne reçoit plus de
///   réponse de 127.0.0.1 et passe au suivant. Internet continue de marcher (sans filtrage), jamais coupé.
///   Tant que le filtre tourne, il répond en quelques millisecondes et le secours ne sert pas.
///
/// Les réglages d'origine sont gardés dans un fichier (son existence veut dire « DNS redirigé ») :
/// ils survivent à un plantage ou à un redémarrage, et « Désactiver la protection » les remet exactement.
/// Changer le DNS de Windows demande les droits administrateur.
/// </summary>
public sealed class WindowsDnsRedirect
{
    /// <summary>Si aucun serveur d'origine ne répond (ex. PC portable changé de réseau) : des serveurs publics.</summary>
    public static readonly IPAddress[] PublicFallbacks = [IPAddress.Parse("1.1.1.1"), IPAddress.Parse("9.9.9.9")];

    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly string _backupFile;

    public WindowsDnsRedirect(string backupFile) => _backupFile = backupFile;

    /// <summary>Le DNS de Windows est redirigé vers le filtre (réglages d'origine sauvegardés).</summary>
    public bool IsActive => File.Exists(_backupFile);

    /// <summary>Une carte réseau et ses réglages DNS d'origine.</summary>
    public sealed record AdapterBackup(int Index, string Name, string Id,
                                       List<string> StaticV4, List<string> StaticV6, List<string> InUse);

    /// <summary>
    /// Les vrais serveurs DNS à utiliser par le filtre : ceux d'origine (gardés à la redirection, sinon ceux en
    /// place maintenant), puis les serveurs publics en dernier recours. Jamais 127.0.0.1 : le filtre s'appellerait lui-même.
    /// </summary>
    public IReadOnlyList<IPEndPoint> Upstreams()
    {
        IEnumerable<string> servers = IsActive
            ? ReadBackup().SelectMany(a => a.InUse)
            : Candidates().SelectMany(c => c.Servers.Select(s => s.ToString()));
        return servers.Select(s => IPAddress.TryParse(s, out var ip) ? ip : null).OfType<IPAddress>()
            .Where(IsRealServer)
            .Concat(PublicFallbacks)
            .Distinct()
            .Select(ip => new IPEndPoint(ip, DnsFilterServer.DnsPort))
            .ToList();
    }

    /// <summary>Fait passer le DNS de Windows par le filtre. <paramref name="withIpv6"/> : le filtre écoute aussi sur ::1.</summary>
    public void Redirect(bool withIpv6)
    {
        var adapters = Candidates();
        if (adapters.Count == 0)
            throw new InvalidOperationException("Aucune carte réseau active avec un serveur DNS : impossible de lancer le filtre DNS.");

        // La sauvegarde d'abord : si quelque chose casse ensuite, « Désactiver » saura tout remettre.
        if (!IsActive)
        {
            var backup = adapters.Select(a => new AdapterBackup(a.Index, a.Name, a.Id,
                ReadStatic(a.Id, ipv6: false), ReadStatic(a.Id, ipv6: true),
                a.Servers.Where(IsRealServer).Select(s => s.ToString()).ToList())).ToList();
            Directory.CreateDirectory(Path.GetDirectoryName(_backupFile)!);
            File.WriteAllText(_backupFile, JsonSerializer.Serialize(backup, JsonOptions));
        }

        var script = new StringBuilder();
        foreach (var adapter in adapters)
        {
            var servers = new List<string> { "127.0.0.1" };
            if (adapter.Servers.FirstOrDefault(s => s.AddressFamily == AddressFamily.InterNetwork && IsRealServer(s)) is { } v4)
                servers.Add(v4.ToString());
            if (withIpv6)
            {
                servers.Add("::1");
                if (adapter.Servers.FirstOrDefault(s => s.AddressFamily == AddressFamily.InterNetworkV6 && IsRealServer(s)) is { } v6)
                    servers.Add(v6.ToString());
            }
            script.AppendLine($"Set-DnsClientServerAddress -InterfaceIndex {adapter.Index} -ServerAddresses {PsList(servers)} -ErrorAction Stop");
        }
        RunPowerShell(script.ToString());
        HostsFileBlocker.FlushDnsCache();
    }

    /// <summary>Remet les réglages DNS d'origine de chaque carte (automatiques ou fixés à la main), puis oublie la sauvegarde.</summary>
    public void Restore()
    {
        if (!IsActive) return;
        var script = new StringBuilder();
        var present = NetworkInterface.GetAllNetworkInterfaces().Select(n => n.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var adapter in ReadBackup().Where(a => present.Contains(a.Id)))
        {
            // D'abord « automatique » (DHCP), puis les serveurs qui étaient fixés à la main, s'il y en avait.
            script.AppendLine($"Set-DnsClientServerAddress -InterfaceIndex {adapter.Index} -ResetServerAddresses -ErrorAction Stop");
            var fixedServers = adapter.StaticV4.Concat(adapter.StaticV6).ToList();
            if (fixedServers.Count > 0)
                script.AppendLine($"Set-DnsClientServerAddress -InterfaceIndex {adapter.Index} -ServerAddresses {PsList(fixedServers)} -ErrorAction Stop");
        }
        if (script.Length > 0) RunPowerShell(script.ToString());
        File.Delete(_backupFile);
        HostsFileBlocker.FlushDnsCache();
    }

    private List<AdapterBackup> ReadBackup()
    {
        try
        {
            return JsonSerializer.Deserialize<List<AdapterBackup>>(File.ReadAllText(_backupFile)) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    // ---- Cartes réseau ----

    private sealed record Candidate(int Index, string Name, string Id, IReadOnlyList<IPAddress> Servers);

    /// <summary>Les cartes actives (Ethernet, Wi-Fi…) qui ont au moins un vrai serveur DNS.</summary>
    private static List<Candidate> Candidates()
    {
        var result = new List<Candidate>();
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up
                || nic.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;
            var props = nic.GetIPProperties();
            var servers = props.DnsAddresses.ToList();
            // Déjà redirigée (127.0.0.1 en tête) : elle compte, ses vrais serveurs restent en secours.
            if (!servers.Any(s => IsRealServer(s) || IPAddress.IsLoopback(s))) continue;
            int? index = TryIndex(() => props.GetIPv4Properties()?.Index) ?? TryIndex(() => props.GetIPv6Properties()?.Index);
            if (index is { } i) result.Add(new Candidate(i, nic.Name, nic.Id, servers));
        }
        return result;
    }

    private static int? TryIndex(Func<int?> read)
    {
        try { return read(); }
        catch (NetworkInformationException) { return null; } // protocole désactivé sur cette carte
    }

    /// <summary>
    /// Un serveur DNS utilisable : ni le filtre lui-même (127.0.0.1, ::1), ni les adresses « fec0:0:0:ffff::1/2/3 »
    /// que Windows affiche quand aucun serveur IPv6 n'est configuré.
    /// </summary>
    public static bool IsRealServer(IPAddress ip) =>
        !IPAddress.IsLoopback(ip) && !ip.Equals(IPAddress.Any) && !ip.Equals(IPAddress.IPv6Any) && !ip.IsIPv6SiteLocal;

    /// <summary>Serveurs fixés à la main dans les réglages de la carte (vide si automatiques).</summary>
    private static List<string> ReadStatic(string adapterId, bool ipv6)
    {
        string key = $@"SYSTEM\CurrentControlSet\Services\{(ipv6 ? "Tcpip6" : "Tcpip")}\Parameters\Interfaces\{adapterId}";
        using var reg = Registry.LocalMachine.OpenSubKey(key);
        string value = reg?.GetValue("NameServer") as string ?? "";
        return value.Split([',', ' '], StringSplitOptions.RemoveEmptyEntries)
            .Where(s => IPAddress.TryParse(s, out var ip) && IsRealServer(ip))
            .ToList();
    }

    // ---- PowerShell ----

    private static string PsList(IEnumerable<string> items) => PowerShellScript.List(items);

    /// <summary>Les cmdlets DnsClient de Windows (Set-DnsClientServerAddress) gèrent IPv4 et IPv6 en une commande.</summary>
    private static void RunPowerShell(string script) => PowerShellScript.Run(script, "changer les réglages DNS de Windows");
}
