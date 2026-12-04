namespace NewGenPeerBlock.Core.Firewall;

/// <summary>
/// Les chiffres du tableau de bord, calculés au fil des paquets bloqués par nos listes :
/// combien, quand (par heure), par quelles listes, vers quelles plages, pour quels programmes.
/// Rien n'est gardé ligne par ligne : seulement des compteurs, donc pas de limite de taille.
/// </summary>
public sealed class PacketStats
{
    private readonly Dictionary<DateTime, int> _perHour = [];
    private readonly Dictionary<string, int> _lists = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _ranges = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _processes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _protocols = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _addresses = [];

    public int Total { get; private set; }
    public int Outgoing { get; private set; }
    public int DistinctAddresses => _addresses.Count;
    public int DistinctProcesses => _processes.Count;

    /// <summary>
    /// Compte un paquet. <paramref name="description"/> : la ligne de <c>ThreatDatabase.Describe</c>,
    /// « level1, Government · Central Intelligence Agency / FBI ».
    /// </summary>
    public void Add(DateTime time, string description, string process, string protocol, bool outgoing, string remoteAddress)
    {
        Total++;
        if (outgoing) Outgoing++;
        Increment(_perHour, new DateTime(time.Year, time.Month, time.Day, time.Hour, 0, 0));
        Increment(_protocols, protocol);
        if (process.Length > 0) Increment(_processes, process);
        _addresses.Add(remoteAddress);

        var (lists, names) = Split(description);
        foreach (string list in lists) Increment(_lists, list);
        foreach (string name in names) Increment(_ranges, name);
    }

    public void Clear()
    {
        _perHour.Clear();
        _lists.Clear();
        _ranges.Clear();
        _processes.Clear();
        _protocols.Clear();
        _addresses.Clear();
        Total = Outgoing = 0;
    }

    /// <summary>Les <paramref name="hours"/> dernières heures, de la plus ancienne à l'heure en cours (0 quand rien n'a été bloqué).</summary>
    public IReadOnlyList<(DateTime Hour, int Count)> PerHour(DateTime now, int hours = 24)
    {
        var current = new DateTime(now.Year, now.Month, now.Day, now.Hour, 0, 0);
        return Enumerable.Range(0, hours)
            .Select(i => current.AddHours(i - hours + 1))
            .Select(h => (h, _perHour.GetValueOrDefault(h)))
            .ToList();
    }

    public IReadOnlyList<(string Name, int Count)> TopLists(int count = 5) => Top(_lists, count);
    public IReadOnlyList<(string Name, int Count)> TopRanges(int count = 5) => Top(_ranges, count);
    public IReadOnlyList<(string Name, int Count)> TopProcesses(int count = 5) => Top(_processes, count);
    public IReadOnlyList<(string Name, int Count)> Protocols() => Top(_protocols, int.MaxValue);

    /// <summary>« a, b · X / Y » → listes [a, b], noms [X, Y].</summary>
    public static (string[] Lists, string[] Names) Split(string description)
    {
        int dot = description.IndexOf(" · ", StringComparison.Ordinal);
        string lists = dot < 0 ? description : description[..dot];
        string names = dot < 0 ? "" : description[(dot + 3)..];
        return (lists.Split(", ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
                names.Split(" / ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
    }

    private static IReadOnlyList<(string Name, int Count)> Top(Dictionary<string, int> counts, int count) =>
        counts.OrderByDescending(c => c.Value).ThenBy(c => c.Key, StringComparer.CurrentCultureIgnoreCase)
              .Take(count).Select(c => (c.Key, c.Value)).ToList();

    private static void Increment<TKey>(Dictionary<TKey, int> counts, TKey key) where TKey : notnull =>
        counts[key] = counts.GetValueOrDefault(key) + 1;
}
