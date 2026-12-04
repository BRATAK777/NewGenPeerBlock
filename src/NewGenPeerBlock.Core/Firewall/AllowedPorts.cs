using NewGenPeerBlock.Core.Settings;

namespace NewGenPeerBlock.Core.Firewall;

/// <summary>Une plage de ports distants, bornes comprises (ex. 3074-3075).</summary>
public sealed record PortRange(int From, int To)
{
    public override string ToString() => From == To ? From.ToString() : $"{From}-{To}";
}

/// <summary>
/// Les ports distants laissés passer malgré les listes, comme « Allow HTTP » de PeerBlock :
/// on peut alors aller sur un site web même si son adresse est dans une liste, mais le P2P vers cette adresse reste coupé.
///
/// Le pare-feu Windows donne toujours raison à une règle de blocage contre une règle d'autorisation : une règle
/// « autoriser le port 443 » ne servirait à rien. Ce sont donc les règles de blocage sortantes qui excluent ces
/// ports : en TCP elles bloquent « 1-79, 81-442, 444-65535 » au lieu de tout (voir <see cref="Complement"/>).
/// </summary>
public sealed class AllowedPorts
{
    public const int MaxPort = 65535;

    /// <summary>Web : HTTP (80) et HTTPS (443) en TCP, plus QUIC / HTTP/3 (443 en UDP) qu'utilisent Chrome, YouTube…</summary>
    public static readonly int[] WebTcp = [80, 443];
    public static readonly int[] WebUdp = [443];
    /// <summary>FTP : connexion de commande (21).</summary>
    public static readonly int[] FtpTcp = [21];
    /// <summary>E-mail : SMTP (25, 465, 587), POP3 (110, 995), IMAP (143, 993).</summary>
    public static readonly int[] MailTcp = [25, 110, 143, 465, 587, 993, 995];

    public static AllowedPorts None { get; } = new([], []);

    public AllowedPorts(IEnumerable<PortRange> tcp, IEnumerable<PortRange> udp)
    {
        Tcp = Merge(tcp);
        Udp = Merge(udp);
    }

    public IReadOnlyList<PortRange> Tcp { get; }
    public IReadOnlyList<PortRange> Udp { get; }

    public bool IsEmpty => Tcp.Count == 0 && Udp.Count == 0;

    /// <summary>Pour savoir si le pare-feu a été écrit avec ces ports (bandeau « changements en attente »).</summary>
    public string Signature => IsEmpty ? "" : $"tcp:{Join(Tcp)}/udp:{Join(Udp)}";

    /// <summary>« TCP 80, 443 · UDP 443 », pour l'interface.</summary>
    public string Describe() => IsEmpty ? "aucun"
        : string.Join(" · ", new[] { ("TCP", Tcp), ("UDP", Udp) }.Where(p => p.Item2.Count > 0).Select(p => $"{p.Item1} {Join(p.Item2, ", ")}"));

    /// <summary>
    /// Les ports à autoriser d'après les réglages : web (permanent, ou pour quelques minutes depuis l'icône de l'horloge),
    /// FTP, e-mail et ports personnalisés (TCP et UDP). Une saisie personnalisée invalide est ignorée.
    /// </summary>
    public static AllowedPorts FromSettings(AppSettings settings, DateTime now)
    {
        var tcp = new List<PortRange>();
        var udp = new List<PortRange>();
        if (settings.AllowWeb || settings.AllowWebUntil > now)
        {
            tcp.AddRange(WebTcp.Select(p => new PortRange(p, p)));
            udp.AddRange(WebUdp.Select(p => new PortRange(p, p)));
        }
        if (settings.AllowFtp) tcp.AddRange(FtpTcp.Select(p => new PortRange(p, p)));
        if (settings.AllowMail) tcp.AddRange(MailTcp.Select(p => new PortRange(p, p)));
        if (TryParse(settings.CustomAllowedPorts, out var custom, out _))
        {
            tcp.AddRange(custom);
            udp.AddRange(custom);
        }
        return new AllowedPorts(tcp, udp);
    }

    /// <summary>
    /// Lit « 27015, 3074-3075 » (virgules, points-virgules ou espaces). Vide : aucune plage, c'est valide.
    /// <paramref name="error"/> dit ce qui ne va pas, en français.
    /// </summary>
    public static bool TryParse(string? text, out List<PortRange> ranges, out string? error)
    {
        ranges = [];
        error = null;
        if (string.IsNullOrWhiteSpace(text)) return true;
        foreach (string part in text.Split([',', ';', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            string[] bounds = part.Split('-', StringSplitOptions.TrimEntries);
            if (bounds.Length > 2 || !int.TryParse(bounds[0], out int from) || !int.TryParse(bounds[^1], out int to))
            {
                error = $"« {part} » n'est pas un port (exemple : 27015 ou 3074-3075).";
                ranges = [];
                return false;
            }
            if (from < 1 || to > MaxPort || from > to)
            {
                error = $"« {part} » : un port va de 1 à {MaxPort}, le plus petit d'abord.";
                ranges = [];
                return false;
            }
            ranges.Add(new PortRange(from, to));
        }
        return true;
    }

    /// <summary>
    /// Tous les ports sauf ceux autorisés, au format du pare-feu : « 1-79,81-442,444-65535 » pour 80 et 443.
    /// Vide si tous les ports sont autorisés (il n'y a alors plus rien à bloquer pour ce protocole).
    /// </summary>
    public static string Complement(IReadOnlyList<PortRange> allowed)
    {
        var parts = new List<string>();
        int next = 1;
        foreach (var r in Merge(allowed))
        {
            if (r.From > next) parts.Add(new PortRange(next, r.From - 1).ToString());
            next = r.To + 1;
        }
        if (next <= MaxPort) parts.Add(new PortRange(next, MaxPort).ToString());
        return string.Join(",", parts);
    }

    /// <summary>Trie et fusionne les plages qui se touchent ou se chevauchent.</summary>
    private static List<PortRange> Merge(IEnumerable<PortRange> ranges)
    {
        var merged = new List<PortRange>();
        foreach (var r in ranges.OrderBy(r => r.From))
        {
            if (merged.Count > 0 && r.From <= merged[^1].To + 1)
                merged[^1] = merged[^1] with { To = Math.Max(merged[^1].To, r.To) };
            else
                merged.Add(r);
        }
        return merged;
    }

    private static string Join(IEnumerable<PortRange> ranges, string separator = ",") => string.Join(separator, ranges);
}
