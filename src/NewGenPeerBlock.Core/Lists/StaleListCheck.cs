using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Core.Lists;

/// <summary>
/// Une liste de blocage qui contient des adresses appartenant aujourd'hui à un grand service
/// (d'après la liste officielle qu'il publie lui-même).
/// </summary>
/// <param name="ListName">La liste en cause (ex. « level1 (Bluetack) »).</param>
/// <param name="Owner">À qui ces adresses appartiennent aujourd'hui (ex. « Amazon AWS »).</param>
/// <param name="Addresses">Nombre d'adresses IPv4 en commun.</param>
/// <param name="OldName">Le nom que la liste donne encore à ces plages, s'il y en a un (ex. « General Electric Company »).</param>
/// <param name="OnPurpose">La liste nomme déjà ces plages d'après le service (« Amazon EC2 ») : elle le bloque exprès, elle n'est pas périmée.</param>
public sealed record StaleOverlap(string ListName, string Owner, ulong Addresses, string? OldName, bool OnPurpose = false)
{
    /// <summary>Une phrase prête à afficher.</summary>
    public string Text => OnPurpose
        ? $"{ListName} bloque exprès {Addresses:N0} adresses de {Owner} (« {OldName} ») : les sites et jeux hébergés chez {Owner} sont coupés."
        : $"{ListName} bloquerait {Addresses:N0} adresses qui appartiennent aujourd'hui à {Owner}" +
          (OldName is null ? "" : $" (la liste les nomme encore « {OldName} »)") + ".";
}

/// <summary>
/// Repère les listes périmées. Les vieilles listes (Bluetack, iBlocklist) ne sont plus mises à jour :
/// des plages ont changé de propriétaire depuis. Exemple réel : 3.0.0.0/8, longtemps à General Electric,
/// appartient maintenant à Amazon AWS ; level1 le bloque encore, donc des jeux et des sites hébergés chez
/// AWS sont coupés. Pour le voir, on compare chaque liste aux listes officielles, toujours à jour, que
/// publient Amazon, Google, Cloudflare et Microsoft. Les filtres volontaires (pays, organisations, FAI)
/// ne sont pas concernés : bloquer un service entier y est voulu.
/// </summary>
public static class StaleListCheck
{
    /// <summary>En dessous d'un /16 (65 536 adresses) en commun, on ne dit rien : quelques adresses louées ne prouvent rien.</summary>
    public const ulong MinAddresses = 65_536;

    /// <summary>Les listes officielles de référence sont retéléchargées au-delà d'une semaine.</summary>
    public static readonly TimeSpan ReferenceMaxAge = TimeSpan.FromDays(7);

    /// <summary>Un service et sa liste officielle. <paramref name="Keyword"/> : une liste qui porte ce nom le bloque exprès.</summary>
    public sealed record Reference(string Owner, string Keyword, BlocklistSource Source);

    /// <summary>
    /// Les références. Identifiants à part (« reference-… ») : elles ne se mélangent pas aux listes
    /// « Organisations » que l'utilisateur coche, et ne bloquent jamais rien.
    /// </summary>
    public static IReadOnlyList<Reference> References { get; } =
    [
        Ref("Amazon AWS", "Amazon", "reference-aws", "https://ip-ranges.amazonaws.com/ip-ranges.json"),
        Ref("Google", "Google", "reference-google", "https://www.gstatic.com/ipranges/goog.json"),
        Ref("Cloudflare", "Cloudflare", "reference-cloudflare", "https://www.cloudflare.com/ips-v4"),
        Ref("Microsoft", "Microsoft", "reference-microsoft", OrganizationSources.RipeStatUrl(8075)),
    ];

    private static Reference Ref(string owner, string keyword, string id, string url) =>
        new(owner, keyword, new BlocklistSource { Id = id, Name = owner + " (référence)", Url = url, Category = "Référence" });

    /// <summary>Les adresses présentes dans les deux ensembles.</summary>
    public static RangeSet Intersect(RangeSet a, RangeSet b) => a.Subtract(a.Subtract(b));

    /// <summary>
    /// Pour chaque liste de blocage (pas les filtres volontaires) et chaque référence : ce qu'elles ont en commun,
    /// à partir de <see cref="MinAddresses"/>. Le plus gros chevauchement d'abord.
    /// </summary>
    public static IReadOnlyList<StaleOverlap> Find(IEnumerable<SourceSnapshot> lists, IEnumerable<(string Owner, string Keyword, RangeSet Ranges)> references)
    {
        var refs = references.ToList();
        var found = new List<StaleOverlap>();
        foreach (var list in lists.Where(l => l.Source.Kind == ListKind.Block && !l.Source.IsFilter))
        {
            foreach (var (owner, keyword, ranges) in refs)
            {
                if (list.Source.Name.Contains(keyword, StringComparison.OrdinalIgnoreCase)) continue; // « Microsoft (Bluetack) » : voulu
                var common = Intersect(list.Ranges, ranges);
                if (common.AddressCount < MinAddresses) continue;
                string? name = MainName(list.Names, common);
                // « US Government Blacklist », « Bogon » : la liste donne son propre nom à toutes ses plages,
                // ce n'est pas l'ancien propriétaire, donc rien d'utile à dire.
                if (name is not null && list.Source.Name.StartsWith(name, StringComparison.OrdinalIgnoreCase)) name = null;
                bool onPurpose = name?.Contains(keyword, StringComparison.OrdinalIgnoreCase) == true;
                found.Add(new StaleOverlap(list.Source.Name, owner, common.AddressCount, name, onPurpose));
            }
        }
        return found.OrderByDescending(f => f.Addresses).ToList();
    }

    /// <summary>Le nom de plage qui couvre le plus d'adresses du chevauchement (ou null si la liste ne nomme pas ses plages).</summary>
    private static string? MainName(RangeNames names, RangeSet common)
    {
        if (names.Count == 0) return null;
        return common.Ranges
            .Select(r => (Name: names.Find(r.Start), Size: (ulong)r.End - r.Start + 1))
            .Where(x => x.Name is not null)
            .GroupBy(x => x.Name!)
            .Select(g => (Name: g.Key, Size: g.Aggregate(0UL, (sum, x) => sum + x.Size)))
            .OrderByDescending(g => g.Size)
            .Select(g => g.Name)
            .FirstOrDefault();
    }
}
