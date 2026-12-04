using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Core.Lists;

/// <summary>
/// Le nom de chaque plage d'une liste, comme les affichait PeerBlock : la ligne
/// <c>FBI:12.5.248.128-12.5.248.255</c> donne le nom « FBI » à ces 128 adresses.
///
/// Les plages d'une liste se chevauchent parfois (une /16 nommée « Ministère », et dedans une /24 nommée
/// « Agence »). À la construction, on les découpe en segments qui ne se chevauchent plus, chacun avec le
/// nom de la plage la plus précise (la plus petite) qui le couvre : un balayage de gauche à droite avec
/// les plages « ouvertes » rangées par taille. Ensuite, trouver une adresse est une simple dichotomie.
/// Chaque nom n'est stocké qu'une fois.
/// </summary>
public sealed class RangeNames
{
    public static readonly RangeNames Empty = new([], [], [], []);

    private readonly uint[] _starts;
    private readonly uint[] _ends;
    private readonly int[] _nameIndex;
    private readonly string[] _names;

    private RangeNames(uint[] starts, uint[] ends, int[] nameIndex, string[] names)
    {
        _starts = starts;
        _ends = ends;
        _nameIndex = nameIndex;
        _names = names;
    }

    /// <summary>Nombre de segments nommés (sans chevauchement).</summary>
    public int Count => _starts.Length;

    /// <summary>Le nom de la plage la plus précise qui contient <paramref name="ip"/>, ou null.</summary>
    public string? Find(uint ip)
    {
        int lo = 0, hi = _starts.Length - 1;
        while (lo <= hi)
        {
            int mid = lo + (hi - lo) / 2;
            if (ip < _starts[mid]) hi = mid - 1;
            else if (ip > _ends[mid]) lo = mid + 1;
            else return _names[_nameIndex[mid]];
        }
        return null;
    }

    /// <summary>Se remplit ligne par ligne pendant la lecture de la liste.</summary>
    public sealed class Builder
    {
        private readonly List<(uint Start, uint End, int Name)> _ranges = [];
        private readonly Dictionary<string, int> _nameIds = new(StringComparer.Ordinal);
        private readonly List<string> _names = [];

        public void Add(IpRange range, string name)
        {
            if (!_nameIds.TryGetValue(name, out int id))
            {
                id = _names.Count;
                _names.Add(name);
                _nameIds[name] = id;
            }
            _ranges.Add((range.Start, range.End, id));
        }

        public RangeNames Build()
        {
            if (_ranges.Count == 0) return Empty;
            _ranges.Sort((a, b) => a.Start.CompareTo(b.Start));

            // Les bornes : chaque début, et chaque lendemain de fin (sur 64 bits : 255.255.255.255 + 1 existe).
            ulong[] points = _ranges.SelectMany(r => new[] { (ulong)r.Start, (ulong)r.End + 1 }).Distinct().Order().ToArray();

            var open = new SortedSet<(ulong Size, int Index)>();     // plages qui couvrent le point, la plus petite en tête
            var closing = new PriorityQueue<int, ulong>();           // plages ouvertes, par lendemain de leur fin
            var starts = new List<uint>();
            var ends = new List<uint>();
            var names = new List<int>();
            int next = 0;

            for (int k = 0; k < points.Length; k++)
            {
                ulong point = points[k];
                while (closing.TryPeek(out int done, out ulong after) && after <= point)
                {
                    closing.Dequeue();
                    open.Remove((Size(done), done));
                }
                while (next < _ranges.Count && _ranges[next].Start == point)
                {
                    open.Add((Size(next), next));
                    closing.Enqueue(next, (ulong)_ranges[next].End + 1);
                    next++;
                }
                if (open.Count == 0 || k + 1 == points.Length) continue;

                uint segStart = (uint)point, segEnd = (uint)(points[k + 1] - 1);
                int name = _ranges[open.Min.Index].Name;
                int last = starts.Count - 1;
                if (last >= 0 && names[last] == name && (ulong)ends[last] + 1 == segStart)
                    ends[last] = segEnd; // même nom que le segment d'avant, collé : on l'allonge
                else
                {
                    starts.Add(segStart);
                    ends.Add(segEnd);
                    names.Add(name);
                }
            }
            return new RangeNames([.. starts], [.. ends], [.. names], [.. _names]);
        }

        private ulong Size(int index) => (ulong)_ranges[index].End - _ranges[index].Start;
    }
}
