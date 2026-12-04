namespace NewGenPeerBlock.Core.Net;

/// <summary>
/// Un ensemble de plages IPv4 triées et sans chevauchement.
///
/// Pourquoi c'est important : les listes contiennent des centaines de milliers
/// d'entrées qui se recoupent. On les fusionne une fois, puis chaque recherche
/// se fait par dichotomie en O(log n) : une vingtaine de comparaisons suffisent
/// pour savoir si une IP est listée, même parmi 500 000 plages.
///
/// L'objet est immuable : on peut le partager entre threads sans verrou.
/// </summary>
public sealed class RangeSet
{
    public static readonly RangeSet Empty = new([]);

    private readonly IpRange[] _ranges;

    private RangeSet(IpRange[] sortedDisjointRanges)
    {
        _ranges = sortedDisjointRanges;
        ulong total = 0;
        foreach (var r in _ranges) total += r.AddressCount;
        AddressCount = total;
    }

    public IReadOnlyList<IpRange> Ranges => _ranges;

    /// <summary>Nombre de plages après fusion.</summary>
    public int Count => _ranges.Length;

    /// <summary>Nombre total d'adresses couvertes.</summary>
    public ulong AddressCount { get; }

    /// <summary>Trie les plages puis fusionne celles qui se touchent ou se chevauchent.</summary>
    public static RangeSet Build(IEnumerable<IpRange> ranges)
    {
        var list = ranges.ToList();
        if (list.Count == 0) return Empty;

        list.Sort((a, b) => a.Start.CompareTo(b.Start));

        var merged = new List<IpRange>(list.Count);
        var current = list[0];
        for (int i = 1; i < list.Count; i++)
        {
            var next = list[i];
            // "+ 1" en ulong : 1.2.3.0-1.2.3.9 et 1.2.3.10-... sont contiguës, on les fusionne.
            if (next.Start <= (ulong)current.End + 1)
            {
                if (next.End > current.End) current = current with { End = next.End };
            }
            else
            {
                merged.Add(current);
                current = next;
            }
        }
        merged.Add(current);
        return new RangeSet(merged.ToArray());
    }

    /// <summary>Recherche par dichotomie : l'IP est-elle dans une des plages ?</summary>
    public bool Contains(uint ip)
    {
        int low = 0, high = _ranges.Length - 1;
        while (low <= high)
        {
            int mid = low + (high - low) / 2;
            var r = _ranges[mid];
            if (ip < r.Start) high = mid - 1;
            else if (ip > r.End) low = mid + 1;
            else return true;
        }
        return false;
    }

    public RangeSet Union(RangeSet other) => Build(_ranges.Concat(other._ranges));

    /// <summary>
    /// Retire de cet ensemble toutes les adresses de <paramref name="other"/>.
    /// Sert à appliquer la liste blanche avant de bloquer.
    /// </summary>
    public RangeSet Subtract(RangeSet other)
    {
        if (Count == 0 || other.Count == 0) return this;

        var result = new List<IpRange>(_ranges.Length);
        var holes = other._ranges;
        int j = 0;

        foreach (var range in _ranges)
        {
            ulong cursor = range.Start;

            // Ignore les "trous" entièrement avant la plage courante.
            while (j < holes.Length && holes[j].End < cursor) j++;

            for (int k = j; k < holes.Length && holes[k].Start <= range.End && cursor <= range.End; k++)
            {
                if (holes[k].Start > cursor)
                    result.Add(new IpRange((uint)cursor, holes[k].Start - 1));
                cursor = Math.Max(cursor, (ulong)holes[k].End + 1);
            }

            if (cursor <= range.End)
                result.Add(new IpRange((uint)cursor, range.End));
        }

        return new RangeSet(result.ToArray());
    }

    /// <summary>
    /// Garde uniquement les adresses présentes dans au moins <paramref name="minCount"/>
    /// ensembles. C'est le "score" : une IP citée par 3 listes différentes est
    /// bien plus sûrement malveillante qu'une IP citée par une seule.
    ///
    /// Algorithme de balayage : chaque plage ouvre (+1) puis ferme (-1) un
    /// compteur ; on garde les segments où le compteur atteint le seuil.
    /// </summary>
    public static RangeSet AtLeast(IReadOnlyCollection<RangeSet> sets, int minCount)
    {
        if (minCount <= 1) return Build(sets.SelectMany(s => s._ranges));
        if (sets.Count < minCount) return Empty;

        var events = new List<(ulong Position, int Delta)>();
        foreach (var set in sets)
        {
            foreach (var r in set._ranges)
            {
                events.Add((r.Start, +1));
                events.Add(((ulong)r.End + 1, -1));
            }
        }
        events.Sort((a, b) => a.Position.CompareTo(b.Position));

        var result = new List<IpRange>();
        int count = 0;
        ulong? openedAt = null;
        int i = 0;
        while (i < events.Count)
        {
            ulong position = events[i].Position;
            while (i < events.Count && events[i].Position == position)
            {
                count += events[i].Delta;
                i++;
            }

            if (count >= minCount && openedAt is null)
            {
                openedAt = position;
            }
            else if (count < minCount && openedAt is ulong start)
            {
                result.Add(new IpRange((uint)start, (uint)(position - 1)));
                openedAt = null;
            }
        }

        return Build(result);
    }
}
