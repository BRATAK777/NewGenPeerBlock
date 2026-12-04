namespace NewGenPeerBlock.Core.Dns;

/// <summary>
/// La décision du filtre DNS pour un nom : bloqué si lui ou un de ses parents est dans les listes
/// (« evil.com » bloque aussi « login.evil.com »), sauf s'il est couvert par une exception.
///
/// Les recherches se font dans des tables de hachage : la réponse est immédiate, même avec des millions
/// de domaines (contrairement au fichier hosts, que Windows relit en entier à chaque changement).
/// L'objet ne change jamais : le filtre en reçoit un nouveau quand les listes changent.
/// </summary>
public sealed class DomainMatcher
{
    public static readonly DomainMatcher Empty = new([], []);

    private readonly HashSet<string> _blocked;
    private readonly HashSet<string> _allowed;

    public DomainMatcher(IEnumerable<string> blocked, IEnumerable<string> exceptions)
    {
        _blocked = new HashSet<string>(blocked, StringComparer.Ordinal);
        _allowed = exceptions.Select(DomainListParser.Normalize).Where(e => e.Length > 0).ToHashSet(StringComparer.Ordinal);
    }

    /// <summary>Nombre de domaines bloqués.</summary>
    public int Count => _blocked.Count;

    public bool IsBlocked(string name) =>
        name.Length > 0
        && !DomainBlocklist.IsCoveredBy(name, _allowed)
        && DomainBlocklist.IsCoveredBy(name, _blocked);
}
