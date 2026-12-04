using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Core.Lists;

/// <summary>
/// Liste blanche. Les réseaux réservés (LAN, loopback, multicast…) et les DNS publics y sont
/// toujours : certaines listes les contiennent, et les bloquer couperait le réseau local
/// de la machine ou la résolution des noms.
/// </summary>
public static class Whitelist
{
    public static readonly IReadOnlyList<(string Cidr, string Label)> ReservedNetworks =
    [
        ("0.0.0.0/8", "Réseau courant"),
        ("10.0.0.0/8", "Réseau privé"),
        ("100.64.0.0/10", "CGNAT opérateur"),
        ("127.0.0.0/8", "Boucle locale"),
        ("169.254.0.0/16", "Lien local (APIPA)"),
        ("172.16.0.0/12", "Réseau privé"),
        ("192.168.0.0/16", "Réseau privé"),
        ("224.0.0.0/4", "Multicast"),
        ("240.0.0.0/4", "Réservé et broadcast"),
        ("::/128", "IPv6 non spécifiée"),
        ("::1/128", "IPv6 boucle locale"),
        ("fe80::/10", "IPv6 lien local"),
        ("fc00::/7", "IPv6 réseau privé (ULA)"),
        ("ff00::/8", "IPv6 multicast"),

        // Anthropic / Claude (API & Claude Code)
        ("160.79.104.0/21", "Anthropic Claude IPv4 (1)"),
        ("153.61.208.0/20", "Anthropic Claude IPv4 (2)"),
        ("2607:6bc0::/48", "Anthropic Claude IPv6"),

        // Les DNS publics : jamais malveillants, et des listes figées les contiennent par erreur
        // (Squidblacklist « Pornography » : des sites morts qui pointent vers 1.1.1.1 ; level1 : 9.9.9.9).
        .. BlockingSafeguard.Essential.Select(e => (e.Address, e.Service)),
    ];

    /// <summary>Réseaux réservés IPv4 et IPv6.</summary>
    public static IpSet Reserved { get; } = Parse(ReservedNetworks.Select(n => n.Cidr));

    /// <summary>Réseaux réservés + entrées de l'utilisateur, v4 ou v6 (les entrées invalides sont ignorées).</summary>
    public static IpSet Build(IEnumerable<string> userEntries) => Reserved.Union(Parse(userEntries));

    private static IpSet Parse(IEnumerable<string> entries)
    {
        var v4 = new List<IpRange>();
        var v6 = new List<Ip6Range>();
        foreach (string entry in entries)
        {
            if (!IpSet.TryParseEntry(entry, out var r4, out var r6, out bool isV6)) continue;
            if (isV6) v6.Add(r6); else v4.Add(r4);
        }
        return new IpSet(RangeSet.Build(v4), RangeSet6.Build(v6));
    }
}