using System.Net.NetworkInformation;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Core.Firewall;

/// <summary>Une carte réseau de Windows, vue par le coupe-circuit.</summary>
/// <param name="Name">Nom affiché dans Windows (« Wi-Fi », « Mullvad », « ProtonVPN ») : c'est lui que le pare-feu attend.</param>
public sealed record NetworkAdapterInfo(string Name, string Description, bool IsUp, bool LooksLikeVpn)
{
    public string Label => Description.Length == 0 || Description == Name ? Name : $"{Name} ({Description})";
}

/// <summary>Les règles à écrire : sur quelles cartes, vers quelles adresses (format du pare-feu, « a-b,c-d »).</summary>
public sealed record KillSwitchPlan(IReadOnlyList<string> Interfaces, string RemoteV4, string RemoteV6)
{
    public bool IsEmpty => Interfaces.Count == 0;
}

/// <summary>
/// Le coupe-circuit VPN (« kill switch ») : si le VPN tombe, plus rien ne sort par la vraie connexion,
/// donc l'adresse IP réelle ne fuit pas.
///
/// Principe, avec le pare-feu Windows seulement : une règle de blocage sortante sur toutes les cartes réseau
/// <b>sauf</b> celle du VPN, vers toutes les adresses <b>sauf</b> le serveur VPN (pour que le VPN puisse se
/// reconnecter) et, si on le souhaite, le réseau local (imprimante, box). Une règle de blocage l'emporte sur
/// toute autorisation : aucun programme ne passe à côté. Tant que le VPN marche, son trafic sort par sa propre
/// carte, que la règle ne touche pas ; quand il tombe, Internet est coupé au lieu de passer en clair.
///
/// Les règles ont leur propre groupe : activer ou désactiver la protection (les listes d'IP) ne les touche pas.
/// </summary>
public static class VpnKillSwitch
{
    public const string RuleGroup = "NewGenPeerBlock - Coupe-circuit VPN";

    /// <summary>Le réseau local : adresses privées, lien local, multidiffusion, diffusion, boucle locale.</summary>
    public static IpSet LocalNetworks { get; } = Parse(
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "224.0.0.0/4", "255.255.255.255",
        "::1", "fe80::/10", "fc00::/7", "ff00::/8");

    /// <summary>Toutes les adresses.</summary>
    public static IpSet Everything { get; } = Parse("0.0.0.0/0", "::/0");

    /// <summary>Mots qui trahissent une carte de VPN (pilotes TAP/TUN d'OpenVPN, WireGuard, Wintun…).</summary>
    private static readonly string[] VpnHints =
        ["vpn", "wireguard", "wintun", "tap-windows", "tap adapter", "openvpn", "tunnel", "nordlynx", "mullvad", "proton", "fortinet", "cisco anyconnect", "zerotier", "tailscale"];

    /// <summary>Les tunnels IPv6 de Windows (Teredo, 6to4, ISATAP, IP-HTTPS) : de type « tunnel », mais pas des VPN.</summary>
    private static readonly string[] WindowsTunnels = ["teredo", "6to4", "isatap", "ip-https"];

    public static bool LooksLikeVpn(string name, string description, NetworkInterfaceType type)
    {
        bool Has(string word) => name.Contains(word, StringComparison.OrdinalIgnoreCase) || description.Contains(word, StringComparison.OrdinalIgnoreCase);
        if (WindowsTunnels.Any(Has)) return false;
        return type is NetworkInterfaceType.Ppp or NetworkInterfaceType.Tunnel || VpnHints.Any(Has);
    }

    /// <summary>Les cartes réseau de Windows (sans la boucle locale), les VPN en premier.</summary>
    public static IReadOnlyList<NetworkAdapterInfo> ListAdapters() =>
        NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .Select(n => new NetworkAdapterInfo(n.Name, n.Description, n.OperationalStatus == OperationalStatus.Up,
                                                LooksLikeVpn(n.Name, n.Description, n.NetworkInterfaceType)))
            .OrderByDescending(a => a.LooksLikeVpn).ThenByDescending(a => a.IsUp).ThenBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase)
            .ToList();

    /// <summary>Le VPN est-il branché ? (sa carte existe et elle est active)</summary>
    public static bool IsVpnUp(IEnumerable<NetworkAdapterInfo> adapters, string vpnAdapter) =>
        adapters.Any(a => a.IsUp && string.Equals(a.Name, vpnAdapter, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Les règles à écrire. Toutes les cartes sauf celle du VPN, même débranchées : quand le Wi-Fi revient,
    /// il est déjà couvert. Une carte apparue après coup (clé USB, partage de connexion) demande de recalculer.
    /// </summary>
    public static KillSwitchPlan Plan(IEnumerable<NetworkAdapterInfo> adapters, string vpnAdapter, bool allowLan, IEnumerable<NetAddress> vpnServers)
    {
        var interfaces = adapters
            .Where(a => !string.Equals(a.Name, vpnAdapter, StringComparison.OrdinalIgnoreCase))
            .Select(a => a.Name)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var servers = vpnServers.ToList();
        var exceptions = new IpSet(
            RangeSet.Build(servers.Where(s => !s.IsV6).Select(s => IpRange.Single(s.AsV4))),
            RangeSet6.Build(servers.Where(s => s.IsV6).Select(s => Ip6Range.Single(s.Value))));
        if (allowLan) exceptions = exceptions.Union(LocalNetworks);

        var blocked = Everything.Subtract(exceptions);
        return new KillSwitchPlan(
            interfaces,
            string.Join(',', blocked.V4.Ranges.Select(r => r.ToFirewallString())),
            string.Join(',', blocked.V6.Ranges.Select(r => r.ToFirewallString())));
    }

    /// <summary>
    /// « 185.65.135.1, fr-par.vpn.exemple.net » → adresses IP et noms à résoudre. Faux si un élément n'est ni l'un ni l'autre.
    /// </summary>
    public static bool TryParseServers(string text, out List<NetAddress> addresses, out List<string> hostNames, out string? error)
    {
        addresses = [];
        hostNames = [];
        error = null;
        foreach (string part in text.Split([',', ';', ' ', '\n', '\r', '\t'], StringSplitOptions.RemoveEmptyEntries))
        {
            if (NetAddress.TryParse(part, out var address)) addresses.Add(address);
            else if (IsHostName(part)) hostNames.Add(part.ToLowerInvariant());
            else
            {
                error = $"« {part} » n'est ni une adresse IP ni un nom de serveur.";
                return false;
            }
        }
        return true;
    }

    private static bool IsHostName(string text) =>
        text.Length is > 0 and <= 253 && text.Contains('.') &&
        text.Split('.').All(label => label.Length is > 0 and <= 63 && label.All(c => char.IsAsciiLetterOrDigit(c) || c == '-')
                                     && label[0] != '-' && label[^1] != '-');

    private static IpSet Parse(params string[] entries)
    {
        var v4 = new List<IpRange>();
        var v6 = new List<Ip6Range>();
        foreach (string entry in entries)
        {
            if (!IpSet.TryParseEntry(entry, out var r4, out var r6, out bool isV6))
                throw new FormatException(entry);
            if (isV6) v6.Add(r6); else v4.Add(r4);
        }
        return new IpSet(RangeSet.Build(v4), RangeSet6.Build(v6));
    }
}

/// <summary>Écrit et retire les règles du coupe-circuit (API COM du pare-feu, droits administrateur).</summary>
public sealed class VpnKillSwitchFirewall
{
    private const int ActionBlock = 0;
    private const int DirectionOut = 2;
    private const int AllProfiles = 0x7FFFFFFF;

    /// <summary>Remplace les règles du coupe-circuit par celles du plan. Renvoie le nombre de règles écrites.</summary>
    public int Engage(KillSwitchPlan plan)
    {
        if (plan.IsEmpty) throw new InvalidOperationException("Aucune carte réseau à couper : le coupe-circuit n'aurait aucun effet.");
        dynamic policy = CreatePolicy();
        foreach (string name in RuleNames(policy)) policy.Rules.Remove(name);
        int count = 0;
        if (plan.RemoteV4.Length > 0) { AddRule(policy, "NewGenPeerBlock - Coupe-circuit VPN IPv4", plan.RemoteV4, plan.Interfaces); count++; }
        if (plan.RemoteV6.Length > 0) { AddRule(policy, "NewGenPeerBlock - Coupe-circuit VPN IPv6", plan.RemoteV6, plan.Interfaces); count++; }
        return count;
    }

    /// <summary>Retire les règles du coupe-circuit. Renvoie le nombre de règles retirées.</summary>
    public int Disengage()
    {
        dynamic policy = CreatePolicy();
        var names = RuleNames(policy);
        foreach (string name in names) policy.Rules.Remove(name);
        return names.Count;
    }

    /// <summary>Les règles du coupe-circuit sont-elles dans le pare-feu ? (elles y restent quand l'appli est fermée)</summary>
    public bool IsEngaged() => RuleNames(CreatePolicy()).Count > 0;

    private static dynamic CreatePolicy()
    {
        var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
            ?? throw new InvalidOperationException("API du pare-feu Windows introuvable.");
        return Activator.CreateInstance(type)!;
    }

    private static void AddRule(dynamic policy, string name, string remoteAddresses, IReadOnlyList<string> interfaces)
    {
        dynamic rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule")!)!;
        rule.Name = name;
        rule.Description = "Coupe-circuit VPN de NewGenPeerBlock : rien ne sort en dehors du VPN.";
        rule.Grouping = VpnKillSwitch.RuleGroup;
        rule.Direction = DirectionOut;
        rule.Action = ActionBlock;
        rule.Profiles = AllProfiles;
        rule.RemoteAddresses = remoteAddresses;
        rule.Interfaces = interfaces.Cast<object>().ToArray(); // noms des cartes, tableau de VARIANT pour l'API COM
        rule.Enabled = true;
        policy.Rules.Add(rule);
    }

    private static List<string> RuleNames(dynamic policy)
    {
        var names = new List<string>();
        foreach (dynamic rule in policy.Rules)
            if ((string?)rule.Grouping == VpnKillSwitch.RuleGroup) names.Add((string)rule.Name);
        return names;
    }
}
