using System.Globalization;
using System.Net;

namespace NewGenPeerBlock.Core.Net;

/// <summary>
/// Le pays d'une adresse IP, hors ligne, d'après les registres Internet régionaux (RIR) : RIPE NCC (Europe,
/// Moyen-Orient), ARIN (Amérique du Nord), APNIC (Asie-Pacifique), LACNIC (Amérique latine), AFRINIC (Afrique).
/// Chacun publie chaque jour, gratuitement et sans compte, la liste des blocs qu'il a attribués et à quel pays :
/// <c>ripencc|FR|ipv4|2.0.0.0|1048576|20100712|allocated</c> (pour l'IPv4, le nombre d'adresses ;
/// pour l'IPv6, la longueur du préfixe).
///
/// C'est le pays du titulaire du bloc, pas forcément celui de la machine (un hébergeur américain peut avoir des
/// serveurs à Paris) : assez juste pour une carte, pas pour localiser quelqu'un.
/// Recherche : tableaux triés et dichotomie, comme <see cref="RangeSet"/>.
/// </summary>
public sealed class CountryDatabase
{
    /// <summary>Les fichiers des cinq registres (version « extended », mise à jour chaque jour).</summary>
    public static IReadOnlyList<(string Registry, string Url)> Sources { get; } =
    [
        ("ripencc", "https://ftp.ripe.net/pub/stats/ripencc/delegated-ripencc-extended-latest"),
        ("arin", "https://ftp.arin.net/pub/stats/arin/delegated-arin-extended-latest"),
        ("apnic", "https://ftp.apnic.net/stats/apnic/delegated-apnic-extended-latest"),
        ("lacnic", "https://ftp.lacnic.net/pub/stats/lacnic/delegated-lacnic-extended-latest"),
        ("afrinic", "https://ftp.afrinic.net/pub/stats/afrinic/delegated-afrinic-extended-latest"),
    ];

    /// <summary>Les attributions changent peu : un nouveau téléchargement par mois suffit.</summary>
    public static readonly TimeSpan MaxAge = TimeSpan.FromDays(30);

    public static CountryDatabase Empty { get; } = new([], []);

    private readonly (uint Start, uint End, string Country)[] _v4;
    private readonly (UInt128 Start, UInt128 End, string Country)[] _v6;

    private CountryDatabase((uint, uint, string)[] v4, (UInt128, UInt128, string)[] v6)
    {
        _v4 = v4;
        _v6 = v6;
    }

    public int Count => _v4.Length + _v6.Length;

    /// <summary>Code ISO du pays (« FR »), ou null : adresse réservée, non attribuée, ou base vide.</summary>
    public string? Find(NetAddress address)
    {
        if (address.IsV6)
        {
            int i = Search(_v6, address.Value, r => r.Start);
            return i >= 0 && address.Value <= _v6[i].End ? _v6[i].Country : null;
        }
        uint ip = address.AsV4;
        int j = Search(_v4, ip, r => r.Start);
        return j >= 0 && ip <= _v4[j].End ? _v4[j].Country : null;
    }

    /// <summary>Le dernier bloc qui commence avant ou à <paramref name="value"/> (-1 s'il n'y en a pas).</summary>
    private static int Search<T, TKey>(T[] items, TKey value, Func<T, TKey> key) where TKey : IComparable<TKey>
    {
        int lo = 0, hi = items.Length - 1, found = -1;
        while (lo <= hi)
        {
            int mid = lo + (hi - lo) / 2;
            if (key(items[mid]).CompareTo(value) <= 0) { found = mid; lo = mid + 1; }
            else hi = mid - 1;
        }
        return found;
    }

    /// <summary>Lit les lignes d'un ou plusieurs fichiers de registres. Les lignes d'en-tête, de résumé ou abîmées sont ignorées.</summary>
    public static CountryDatabase Parse(IEnumerable<string> lines)
    {
        var v4 = new List<(uint, uint, string)>();
        var v6 = new List<(UInt128, UInt128, string)>();
        foreach (string line in lines)
        {
            if (line.Length == 0 || line[0] == '#') continue;
            string[] f = line.Split('|');
            if (f.Length < 7 || f[1].Length != 2 || f[1] == "ZZ") continue; // ZZ : réservé ou pas encore attribué
            if (f[6] is not ("allocated" or "assigned")) continue;
            string country = f[1].ToUpperInvariant();
            if (f[2] == "ipv4" && IPv4.TryParse(f[3], out uint start) && ulong.TryParse(f[4], CultureInfo.InvariantCulture, out ulong count) && count > 0)
            {
                ulong end = start + count - 1;
                if (end <= uint.MaxValue) v4.Add((start, (uint)end, country));
            }
            else if (f[2] == "ipv6" && IPAddress.TryParse(f[3], out var address) && int.TryParse(f[4], out int prefix) && prefix is > 0 and <= 128
                     && NetAddress.TryParse(address.ToString(), out var net) && net.IsV6)
            {
                UInt128 hostMask = prefix == 128 ? UInt128.Zero : UInt128.MaxValue >> prefix;
                v6.Add((net.Value & ~hostMask, net.Value | hostMask, country));
            }
        }
        return new CountryDatabase(
            v4.OrderBy(r => r.Item1).ToArray(),
            v6.OrderBy(r => r.Item1).ToArray());
    }

    /// <summary>Le fichier en cache d'un registre.</summary>
    public static string CacheFile(string cacheDirectory, string registry) => Path.Combine(cacheDirectory, $"pays-{registry}.txt");

    /// <summary>Les fichiers des registres absents ou plus vieux que <see cref="MaxAge"/>.</summary>
    public static IEnumerable<(string Registry, string Url)> Outdated(string cacheDirectory, DateTime now) =>
        Sources.Where(s =>
        {
            var file = new FileInfo(CacheFile(cacheDirectory, s.Registry));
            return !file.Exists || now - file.LastWriteTime > MaxAge;
        });

    /// <summary>Télécharge un fichier de registre dans le cache (fichier temporaire puis remplacement : jamais de fichier à moitié écrit).</summary>
    public static async Task DownloadAsync(HttpClient http, string cacheDirectory, string registry, string url, CancellationToken ct = default)
    {
        Directory.CreateDirectory(cacheDirectory);
        string target = CacheFile(cacheDirectory, registry), temp = target + ".part";
        using (var response = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false))
        {
            response.EnsureSuccessStatusCode();
            await using var file = File.Create(temp);
            await response.Content.CopyToAsync(file, ct).ConfigureAwait(false);
        }
        File.Move(temp, target, overwrite: true);
    }

    /// <summary>Charge les fichiers déjà en cache (ceux qui manquent sont simplement absents de la base).</summary>
    public static CountryDatabase LoadCache(string cacheDirectory)
    {
        var files = Sources.Select(s => CacheFile(cacheDirectory, s.Registry)).Where(File.Exists).ToList();
        return files.Count == 0 ? Empty : Parse(files.SelectMany(File.ReadLines));
    }

    /// <summary>Le nom du pays en français (« États-Unis »), sinon le code.</summary>
    public static string NameOf(string code)
    {
        try
        {
            return new RegionInfo(code).DisplayName;
        }
        catch (ArgumentException)
        {
            return code;
        }
    }
}
