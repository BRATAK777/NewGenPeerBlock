using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Core.Lists;

/// <summary>
/// Garde-fou contre les faux positifs graves : avant de bloquer, on vérifie que la liste
/// ne coupe pas un service essentiel (les serveurs DNS publics, et ceux qu'utilise ce PC)
/// ni une part démesurée d'Internet, comme le faisait PeerBlock avec 17 % des adresses.
/// </summary>
public static class BlockingSafeguard
{
    /// <summary>Au-delà de 1 % des adresses IPv4 (≈ 43 millions), on prévient.</summary>
    public const double LargeShare = 0.01;

    public static readonly IReadOnlyList<(string Address, string Service)> Essential =
    [
        ("1.1.1.1", "DNS Cloudflare 1.1.1.1"),
        ("1.0.0.1", "DNS Cloudflare 1.0.0.1"),
        ("8.8.8.8", "DNS Google 8.8.8.8"),
        ("8.8.4.4", "DNS Google 8.8.4.4"),
        ("9.9.9.9", "DNS Quad9 9.9.9.9"),
        ("208.67.222.222", "DNS OpenDNS"),
        ("2606:4700:4700::1111", "DNS Cloudflare (IPv6)"),
        ("2001:4860:4860::8888", "DNS Google (IPv6)"),
    ];

    /// <summary>
    /// Les problèmes détectés, en phrases prêtes à afficher (liste vide = rien à signaler).
    /// <paramref name="localDnsServers"/> : les serveurs DNS configurés sur la machine.
    /// </summary>
    public static IReadOnlyList<string> Check(IpSet toBlock, IEnumerable<NetAddress> localDnsServers)
    {
        var warnings = new List<string>();

        var essential = Essential
            .Select(e => NetAddress.TryParse(e.Address, out var a) ? (Address: a, e.Service) : throw new InvalidOperationException(e.Address))
            .Concat(localDnsServers.Select(a => (Address: a, Service: $"ton serveur DNS {a}")))
            .Where(e => toBlock.Contains(e.Address))
            .Select(e => e.Service)
            .Distinct()
            .ToList();
        if (essential.Count > 0)
            warnings.Add($"Bloquerait {string.Join(", ", essential)} : la navigation peut tomber en panne.");

        double share = toBlock.V4.AddressCount / 4_294_967_296d;
        if (share >= LargeShare)
            warnings.Add($"Bloquerait {share:P1} de toutes les adresses IPv4 d'Internet : vérifie que c'est voulu " +
                         "(pays, grande entreprise…), sinon attends-toi à des faux positifs.");

        return warnings;
    }
}
