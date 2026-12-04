using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Core.Lists;

/// <summary>Le contenu chargé d'une source à un instant donné.</summary>
public sealed class SourceSnapshot
{
    public required BlocklistSource Source { get; init; }
    public required RangeSet Ranges { get; init; }

    /// <summary>Plages IPv6 de la liste (vide pour la plupart des vieilles listes).</summary>
    public RangeSet6 Ranges6 { get; init; } = RangeSet6.Empty;

    public DateTime? LastUpdated { get; init; }

    /// <summary>Le nom des plages, quand la liste en donne (formats P2P et DAT de PeerBlock) : « FBI », « Central Intelligence Agency »…</summary>
    public RangeNames Names { get; init; } = RangeNames.Empty;

    public IpSet All => new(Ranges, Ranges6);
}

/// <summary>
/// La base de menaces : toutes les sources chargées. Immuable, on en
/// reconstruit une nouvelle à chaque mise à jour.
/// </summary>
public sealed class ThreatDatabase
{
    public static readonly ThreatDatabase Empty = new([]);

    private readonly SourceSnapshot[] _snapshots;

    /// <summary>Seules les listes de blocage entrent dans la base ; les listes d'autorisation vont dans la liste blanche.</summary>
    public ThreatDatabase(IEnumerable<SourceSnapshot> snapshots) =>
        _snapshots = snapshots.Where(s => s.Source.Kind == ListKind.Block).ToArray();

    public IReadOnlyList<SourceSnapshot> Snapshots => _snapshots;

    /// <summary>Les listes activées qui contiennent cette IP (score : voir <see cref="IndependentSources"/>).</summary>
    public IReadOnlyList<BlocklistSource> Match(uint ip) => Match(NetAddress.V4(ip));

    /// <summary>Pareil, pour une adresse IPv4 ou IPv6.</summary>
    public IReadOnlyList<BlocklistSource> Match(NetAddress address)
    {
        List<BlocklistSource>? matches = null;
        foreach (var snapshot in _snapshots)
        {
            bool hit = address.IsV6 ? snapshot.Ranges6.Contains(address.Value) : snapshot.Ranges.Contains(address.AsV4);
            if (snapshot.Source.Enabled && hit)
                (matches ??= []).Add(snapshot.Source);
        }
        return matches ?? (IReadOnlyList<BlocklistSource>)[];
    }

    /// <summary>
    /// Le nom de la plage qui contient cette IP dans les listes cochées (« FBI », « Central Intelligence Agency »),
    /// ou null si aucune liste ne nomme ses plages. Plusieurs noms différents : séparés par « / ».
    /// </summary>
    public string? RangeName(NetAddress address)
    {
        if (address.IsV6) return null; // les listes nommées (P2P, DAT) sont toutes en IPv4
        var names = _snapshots
            .Where(s => s.Source.Enabled)
            .Select(s => s.Names.Find(address.AsV4))
            .OfType<string>()
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(3)
            .ToList();
        return names.Count == 0 ? null : string.Join(" / ", names);
    }

    /// <summary>
    /// En une ligne, pour les journaux : « level1, Government · FBI Criminal Justice Information Systems »,
    /// ou "" si l'adresse n'est dans aucune liste cochée.
    /// </summary>
    public string Describe(NetAddress address)
    {
        var matches = Match(address);
        if (matches.Count == 0) return "";
        string lists = string.Join(", ", matches.Select(m => m.Name));
        return RangeName(address) is { } name ? $"{lists} · {name}" : lists;
    }

    /// <summary>
    /// Les sources indépendantes qui signalent une IP, d'après les listes qui la contiennent :
    /// <list type="bullet">
    /// <item>les filtres (pays, organisations, FAI) ne sont pas des signalements : ignorés ;</item>
    /// <item>les listes d'une même famille (Spamhaus DROP et DROPv6…) comptent une fois ;</item>
    /// <item>un agrégat (IPsum, FireHOL…) ne compte pas si l'une des listes qu'il reprend signale aussi l'IP.</item>
    /// </list>
    /// C'est ce nombre qui est comparé au seuil.
    /// </summary>
    public static IReadOnlyList<string> IndependentSources(IReadOnlyList<BlocklistSource> matches)
    {
        var threats = matches.Where(m => !m.IsFilter).ToList();
        var families = threats.Select(m => m.FamilyKey).ToHashSet();
        return threats
            .Where(m => !m.Includes.Any(families.Contains))
            .Select(m => m.FamilyKey)
            .Distinct()
            .ToList();
    }

    /// <summary>Bloquée si un filtre coché la contient, ou si assez de sources indépendantes la signalent.</summary>
    public static bool IsBlocked(IReadOnlyList<BlocklistSource> matches, int minSources) =>
        matches.Any(m => m.IsFilter) || IndependentSources(matches).Count >= minSources;

    /// <summary>
    /// Les plages à bloquer : celles signalées par au moins <paramref name="minSources"/> sources
    /// indépendantes, plus les filtres cochés, moins la liste blanche.
    /// </summary>
    public RangeSet BuildBlocklist(int minSources, RangeSet whitelist) =>
        BuildBlocklist(minSources, new IpSet(whitelist, RangeSet6.Empty)).V4;

    /// <summary>
    /// Pareil en IPv4 + IPv6. Même règle que <see cref="IndependentSources"/>, mais sur des ensembles :
    /// pour chaque famille, on retire de chaque agrégat les adresses déjà signalées par les familles
    /// qu'il reprend, puis on garde les adresses présentes dans au moins N familles.
    /// </summary>
    public IpSet BuildBlocklist(int minSources, IpSet whitelist)
    {
        var enabled = _snapshots.Where(s => s.Source.Enabled).ToList();
        var filters = enabled.Where(s => s.Source.IsFilter).Aggregate(IpSet.Empty, (acc, s) => acc.Union(s.All));

        var threats = enabled.Where(s => !s.Source.IsFilter).ToList();
        var familySets = threats
            .GroupBy(s => s.Source.FamilyKey)
            .ToDictionary(g => g.Key, g => g.Aggregate(IpSet.Empty, (acc, s) => acc.Union(s.All)));

        var independent = threats
            .GroupBy(s => s.Source.FamilyKey)
            .Select(g => g
                .Select(s => s.Source.Includes
                    .Where(familySets.ContainsKey)
                    .Aggregate(s.All, (set, family) => set.Subtract(familySets[family])))
                .Aggregate(IpSet.Empty, (acc, set) => acc.Union(set)))
            .ToList();

        return IpSet.AtLeast(independent, minSources).Union(filters).Subtract(whitelist);
    }
}
