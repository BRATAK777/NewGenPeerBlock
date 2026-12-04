using System.Collections.Concurrent;
using System.Management;
using System.Net;

namespace NewGenPeerBlock.Core.Net;

/// <summary>Le nom d'une adresse, et d'où il vient.</summary>
/// <param name="Name">« www.fbi.gov », ou pour le DNS inverse « server-13-227-231-73.fra56.r.cloudfront.net ».</param>
/// <param name="IsReverse">Trouvé par le DNS inverse (PTR) : le nom de la machine chez l'hébergeur, pas le site demandé.</param>
public sealed record DomainName(string Name, bool IsReverse)
{
    /// <summary>Pour l'interface : le DNS inverse est marqué « ≈ » (approximatif : c'est l'hébergeur qui parle).</summary>
    public string Text => IsReverse ? "≈ " + Name : Name;
}

/// <summary>
/// Retrouve le nom de domaine derrière une adresse IP, pour écrire « chrome → 13.227.231.73 (www.fbi.gov) »
/// au lieu d'une adresse nue. Trois sources, de la plus sûre à la plus approximative :
/// <list type="number">
/// <item>les réponses vues passer par le filtre DNS de l'appli (quand il tourne) : <see cref="Remember"/> ;</item>
/// <item>le cache DNS de Windows (classe WMI MSFT_DNSClientCache, sans droits administrateur) : les noms que le PC
///   vient de résoudre et les adresses obtenues ;</item>
/// <item>sinon le DNS inverse (PTR) de l'adresse : le nom que l'hébergeur donne à sa machine. Il ne dit pas quel site,
///   mais il dit souvent chez qui (« …cloudfront.net » : Amazon CloudFront).</item>
/// </list>
/// Une adresse peut servir plusieurs sites (CDN) : on garde le dernier nom vu, c'est le plus probable.
/// Les navigateurs en « DNS sécurisé » (DoH) contournent Windows : leurs noms ne sont alors connus que par le DNS inverse.
/// </summary>
public sealed class DomainNames
{
    /// <summary>Au-delà, les noms les plus anciens sont oubliés.</summary>
    public const int MaxEntries = 50_000;

    private static readonly TimeSpan CacheReadInterval = TimeSpan.FromSeconds(3);
    private static readonly TimeSpan ReverseTimeout = TimeSpan.FromSeconds(3);

    private readonly ConcurrentDictionary<NetAddress, (DomainName Name, long Order)> _names = new();
    private readonly ConcurrentDictionary<NetAddress, byte> _reverseTried = new();
    private readonly SemaphoreSlim _reverseSlots = new(4); // 4 requêtes PTR à la fois, pas plus
    private readonly object _cacheLock = new();
    private DateTime _lastCacheRead = DateTime.MinValue;
    private long _order;

    /// <summary>De nouveaux noms sont connus (pour remplir les lignes déjà affichées). Peut arriver depuis n'importe quel thread.</summary>
    public event Action? Updated;

    public int Count => _names.Count;

    /// <summary>Le nom connu pour cette adresse, ou null.</summary>
    public DomainName? Find(NetAddress address) => _names.TryGetValue(address, out var entry) ? entry.Name : null;

    /// <summary>Un nom et les adresses qu'il a données (réponse DNS). Un nom direct remplace un nom trouvé par DNS inverse.</summary>
    public void Remember(string name, IEnumerable<NetAddress> addresses)
    {
        bool changed = false;
        foreach (var address in addresses) changed |= Store(address, new DomainName(name.TrimEnd('.'), IsReverse: false));
        if (changed) Updated?.Invoke();
    }

    public void Remember(string name, IEnumerable<IPAddress> addresses) =>
        Remember(name, addresses.Select(a => NetAddress.TryParse(a.ToString(), out var n) ? n : (NetAddress?)null).OfType<NetAddress>());

    private bool Store(NetAddress address, DomainName name)
    {
        if (_names.TryGetValue(address, out var old) && (old.Name == name || (name.IsReverse && !old.Name.IsReverse)))
            return false; // déjà connu, ou un nom direct qu'un DNS inverse ne doit pas écraser
        _names[address] = (name, Interlocked.Increment(ref _order));
        if (_names.Count > MaxEntries) Trim();
        return true;
    }

    private void Trim()
    {
        foreach (var key in _names.OrderBy(p => p.Value.Order).Take(_names.Count - MaxEntries * 9 / 10).Select(p => p.Key).ToList())
            _names.TryRemove(key, out _);
    }

    /// <summary>
    /// Relit le cache DNS de Windows (au plus toutes les 3 secondes, quel que soit le nombre d'appels).
    /// À appeler hors du thread de l'interface : une requête WMI prend de 50 à 300 ms.
    /// </summary>
    public void ReadWindowsCache()
    {
        lock (_cacheLock)
        {
            if (DateTime.UtcNow - _lastCacheRead < CacheReadInterval) return;
            _lastCacheRead = DateTime.UtcNow;
        }
        bool changed = false;
        try
        {
            using var searcher = new ManagementObjectSearcher(@"root\StandardCimv2",
                "SELECT Entry, Data FROM MSFT_DNSClientCache WHERE Type = 1 OR Type = 28");
            foreach (ManagementBaseObject record in searcher.Get())
            {
                using (record)
                {
                    // Entry : le nom demandé (www.fbi.gov), même quand l'adresse vient d'un alias (CNAME) vers le CDN.
                    if (record["Entry"] is string entry && record["Data"] is string data && NetAddress.TryParse(data, out var address))
                        changed |= Store(address, new DomainName(entry.TrimEnd('.'), IsReverse: false));
                }
            }
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException or System.Runtime.InteropServices.COMException or PlatformNotSupportedException)
        {
            // WMI indisponible : on fera sans (DNS inverse).
        }
        if (changed) Updated?.Invoke();
    }

    /// <summary>
    /// Nom inconnu : relit le cache de Windows, puis lance une seule fois par adresse une requête DNS inverse en arrière-plan.
    /// Le résultat arrive par <see cref="Updated"/>.
    /// </summary>
    public void Resolve(NetAddress address)
    {
        if (Find(address) is not null || !_reverseTried.TryAdd(address, 0)) return;
        _ = Task.Run(async () =>
        {
            ReadWindowsCache();
            if (Find(address) is not null) return;
            await _reverseSlots.WaitAsync().ConfigureAwait(false);
            try
            {
                var lookup = System.Net.Dns.GetHostEntryAsync(IPAddress.Parse(address.ToString()));
                if (await Task.WhenAny(lookup, Task.Delay(ReverseTimeout)).ConfigureAwait(false) != lookup) return;
                string host = (await lookup.ConfigureAwait(false)).HostName;
                if (string.IsNullOrEmpty(host) || NetAddress.TryParse(host, out _)) return; // pas de nom : Windows renvoie l'adresse
                if (Store(address, new DomainName(host.TrimEnd('.'), IsReverse: true))) Updated?.Invoke();
            }
            catch (Exception ex) when (ex is System.Net.Sockets.SocketException or ArgumentException)
            {
                // pas d'enregistrement PTR : l'adresse reste sans nom
            }
            finally
            {
                _reverseSlots.Release();
            }
        });
    }
}
