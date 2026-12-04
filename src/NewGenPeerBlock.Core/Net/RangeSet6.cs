namespace NewGenPeerBlock.Core.Net;

/// <summary>
/// Plages IPv6 triées et fusionnées : même principe que <see cref="RangeSet"/>
/// (fusion, recherche par dichotomie, soustraction, score), sur 128 bits.
///
/// Seule vraie différence : en IPv4 on calculait "fin + 1" dans un entier plus grand
/// (ulong) pour éviter le dépassement. Il n'existe pas d'entier plus grand que 128 bits,
/// donc on traite à part le cas où une plage se termine sur la toute dernière adresse.
/// </summary>
public sealed class RangeSet6
{
    public static readonly RangeSet6 Empty = new([]);

    private readonly Ip6Range[] _ranges;

    private RangeSet6(Ip6Range[] sortedDisjointRanges) => _ranges = sortedDisjointRanges;

    public IReadOnlyList<Ip6Range> Ranges => _ranges;
    public int Count => _ranges.Length;

    public static RangeSet6 Build(IEnumerable<Ip6Range> ranges)
    {
        var list = ranges.ToList();
        if (list.Count == 0) return Empty;
        list.Sort((a, b) => a.Start.CompareTo(b.Start));

        var merged = new List<Ip6Range>(list.Count);
        var current = list[0];
        for (int i = 1; i < list.Count; i++)
        {
            var next = list[i];
            if (current.End == UInt128.MaxValue || next.Start <= current.End + 1)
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
        return new RangeSet6(merged.ToArray());
    }

    public bool Contains(UInt128 ip)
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

    public RangeSet6 Union(RangeSet6 other) => Build(_ranges.Concat(other._ranges));

    public RangeSet6 Subtract(RangeSet6 other)
    {
        if (Count == 0 || other.Count == 0) return this;

        var result = new List<Ip6Range>(_ranges.Length);
        var holes = other._ranges;
        int j = 0;

        foreach (var range in _ranges)
        {
            UInt128 cursor = range.Start;
            bool exhausted = false; // un trou va jusqu'à la dernière adresse IPv6 : plus rien après

            while (j < holes.Length && holes[j].End < cursor) j++;

            for (int k = j; k < holes.Length && holes[k].Start <= range.End && cursor <= range.End; k++)
            {
                if (holes[k].Start > cursor)
                    result.Add(new Ip6Range(cursor, holes[k].Start - 1));
                if (holes[k].End == UInt128.MaxValue) { exhausted = true; break; }
                if (holes[k].End + 1 > cursor) cursor = holes[k].End + 1;
            }

            if (!exhausted && cursor <= range.End)
                result.Add(new Ip6Range(cursor, range.End));
        }

        return new RangeSet6(result.ToArray());
    }

    /// <summary>Adresses présentes dans au moins <paramref name="minCount"/> ensembles (balayage, comme en IPv4).</summary>
    public static RangeSet6 AtLeast(IReadOnlyCollection<RangeSet6> sets, int minCount)
    {
        if (minCount <= 1) return Build(sets.SelectMany(s => s._ranges));
        if (sets.Count < minCount) return Empty;

        var events = new List<(UInt128 Position, int Delta)>();
        foreach (var set in sets)
        {
            foreach (var r in set._ranges)
            {
                events.Add((r.Start, +1));
                if (r.End != UInt128.MaxValue) events.Add((r.End + 1, -1)); // sinon la plage reste ouverte jusqu'au bout
            }
        }
        events.Sort((a, b) => a.Position.CompareTo(b.Position));

        var result = new List<Ip6Range>();
        int count = 0;
        UInt128? openedAt = null;
        int i = 0;
        while (i < events.Count)
        {
            UInt128 position = events[i].Position;
            while (i < events.Count && events[i].Position == position)
            {
                count += events[i].Delta;
                i++;
            }

            if (count >= minCount && openedAt is null) openedAt = position;
            else if (count < minCount && openedAt is UInt128 start)
            {
                result.Add(new Ip6Range(start, position - 1));
                openedAt = null;
            }
        }
        if (openedAt is UInt128 last) result.Add(new Ip6Range(last, UInt128.MaxValue));

        return Build(result);
    }
}

/// <summary>Un ensemble d'adresses IPv4 et IPv6, manipulé comme un tout.</summary>
public sealed record IpSet(RangeSet V4, RangeSet6 V6)
{
    public static readonly IpSet Empty = new(RangeSet.Empty, RangeSet6.Empty);

    public bool Contains(NetAddress address) => address.IsV6 ? V6.Contains(address.Value) : V4.Contains(address.AsV4);
    public bool Contains(uint ipv4) => V4.Contains(ipv4);

    /// <summary>Nombre de plages (v4 + v6).</summary>
    public int Count => V4.Count + V6.Count;

    public IpSet Union(IpSet other) => new(V4.Union(other.V4), V6.Union(other.V6));
    public IpSet Subtract(IpSet other) => new(V4.Subtract(other.V4), V6.Subtract(other.V6));

    public static IpSet AtLeast(IReadOnlyCollection<IpSet> sets, int minCount) => new(
        RangeSet.AtLeast(sets.Select(s => s.V4).ToList(), minCount),
        RangeSet6.AtLeast(sets.Select(s => s.V6).ToList(), minCount));

    /// <summary>Analyse "1.2.3.0/24", "2001:db8::/32", une IP seule ou une plage "a-b", v4 ou v6.</summary>
    public static bool TryParseEntry(string text, out IpRange v4, out Ip6Range v6, out bool isV6)
    {
        v6 = default;
        isV6 = false;
        if (IpRange.TryParse(text, out v4)) return true;
        isV6 = Ip6Range.TryParse(text, out v6);
        return isV6;
    }
}
