using NewGenPeerBlock.Core.Lists;

namespace NewGenPeerBlock.Core.Dns;

/// <summary>Le contenu chargé d'une liste de domaines.</summary>
public sealed class DomainSnapshot
{
    public required BlocklistSource Source { get; init; }
    public required IReadOnlySet<string> Domains { get; init; }
    public DateTime? LastUpdated { get; init; }

    public static DomainSnapshot Parse(BlocklistSource source, TextReader reader, DateTime? lastUpdated) => new()
    {
        Source = source,
        Domains = DomainListParser.Parse(reader).ToHashSet(StringComparer.Ordinal),
        LastUpdated = lastUpdated,
    };
}

/// <summary>Fusionne les listes de domaines activées et retire les exceptions de l'utilisateur.</summary>
public static class DomainBlocklist
{
    /// <summary>
    /// Union des listes activées, triée, sans les exceptions. Une exception couvre
    /// aussi ses sous-domaines : "exemple.com" protège "cdn.exemple.com".
    /// </summary>
    public static IReadOnlyList<string> Build(IEnumerable<DomainSnapshot> snapshots, IEnumerable<string> exceptions)
    {
        var allowed = exceptions.Select(DomainListParser.Normalize).Where(e => e.Length > 0).ToHashSet();
        var result = new HashSet<string>(StringComparer.Ordinal);
        foreach (var snapshot in snapshots.Where(s => s.Source.Enabled))
            result.UnionWith(snapshot.Domains);

        if (allowed.Count > 0) result.RemoveWhere(d => IsCoveredBy(d, allowed));
        return result.Order(StringComparer.Ordinal).ToList();
    }

    /// <summary>Le domaine ou l'un de ses parents est-il dans l'ensemble ?</summary>
    public static bool IsCoveredBy(string domain, IReadOnlySet<string> set)
    {
        string current = domain;
        while (true)
        {
            if (set.Contains(current)) return true;
            int dot = current.IndexOf('.');
            if (dot < 0) return false;
            current = current[(dot + 1)..];
        }
    }

    /// <summary>Les listes activées qui contiennent ce domaine (ou un de ses parents).</summary>
    public static IReadOnlyList<BlocklistSource> Match(IEnumerable<DomainSnapshot> snapshots, string domain) =>
        snapshots.Where(s => s.Source.Enabled && IsCoveredBy(domain, s.Domains)).Select(s => s.Source).ToList();
}
