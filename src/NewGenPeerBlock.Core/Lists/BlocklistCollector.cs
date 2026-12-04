using System.IO.Compression;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using NewGenPeerBlock.Core.Dns;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Core.Lists;

/// <summary>
/// Télécharge les listes (ou importe un fichier local), les garde en cache sur
/// le disque et les transforme en <see cref="RangeSet"/>. Le cache permet de
/// démarrer hors ligne. Les fichiers compressés en gzip (.gz, comme les
/// anciennes listes PeerBlock / I-Blocklist) sont décompressés automatiquement.
/// </summary>
public sealed class BlocklistCollector : IDisposable
{
    private readonly HttpClient _http;
    private readonly string _cacheDirectory;
    private readonly string _seedDirectory;

    /// <summary>
    /// Dossier « cache-initial » à côté de l'exe : toutes les listes par défaut (IP et domaines),
    /// téléchargées au moment du build et compressées. Une liste jamais téléchargée sur ce PC part
    /// de cette copie : rien à télécharger au premier lancement, seulement les mises à jour ensuite.
    /// </summary>
    public const string SeedFolderName = "cache-initial";

    /// <summary>Dans <see cref="SeedFolderName"/> : la date de téléchargement de chaque liste (id, tabulation, date ISO).</summary>
    public const string SeedDatesFile = "dates.txt";

    public static string DefaultSeedDirectory => Path.Combine(AppContext.BaseDirectory, SeedFolderName);

    public BlocklistCollector(string cacheDirectory, string? seedDirectory = null)
    {
        _cacheDirectory = cacheDirectory;
        _seedDirectory = seedDirectory ?? DefaultSeedDirectory;
        Directory.CreateDirectory(cacheDirectory);
        _http = new HttpClient { Timeout = TimeSpan.FromSeconds(120) };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("NewGenPeerBlock/0.1");
    }

    private string CachePath(BlocklistSource source) => Path.Combine(_cacheDirectory, source.Id + ".txt");

    /// <summary>Télécharge la source, met le cache à jour et renvoie son contenu analysé.</summary>
    public async Task<SourceSnapshot> DownloadAsync(BlocklistSource source, CancellationToken ct = default)
    {
        // ConfigureAwait(false) : l'analyse (parfois un million de lignes) ne doit pas
        // revenir sur le thread de l'interface, sinon la fenêtre se figerait.
        // Une source peut avoir plusieurs adresses (ex. IPv4 + IPv6) : on les met bout à bout.
        var parts = new List<string>();
        foreach (string url in source.AllUrls)
        {
            byte[] data = await _http.GetByteArrayAsync(url, ct).ConfigureAwait(false);
            parts.Add(ToListText(DecodeText(data)));
        }
        string text = string.Join('\n', parts);
        await WriteCacheAsync(source, text, ct).ConfigureAwait(false);
        return Parse(source, new StringReader(text), DateTime.Now);
    }

    // Un réseau CIDR entre guillemets dans du JSON : "157.240.0.0/16" ou "2a03:2880::/32".
    private static readonly Regex JsonPrefix = new(@"""([0-9A-Fa-f:.]+/\d{1,3})""", RegexOptions.Compiled);

    /// <summary>
    /// Les listes officielles (Amazon, Google) et RIPEstat répondent en JSON, chacune avec
    /// sa propre structure. Plutôt qu'un lecteur par format, on extrait tous les réseaux
    /// CIDR écrits entre guillemets : une ligne par réseau, comme une liste ordinaire.
    /// </summary>
    public static string ToListText(string text)
    {
        var trimmed = text.AsSpan().TrimStart();
        if (trimmed.IsEmpty || trimmed[0] is not ('{' or '[')) return text;
        return string.Join('\n', JsonPrefix.Matches(text).Select(m => m.Groups[1].Value));
    }

    /// <summary>Nom du titulaire d'un AS (ex. "FACEBOOK - Facebook, Inc."), ou null.</summary>
    public async Task<string?> GetAsHolderAsync(int asn, CancellationToken ct = default)
    {
        using var doc = await _http.GetFromJsonAsync<JsonDocument>(OrganizationSources.AsOverviewUrl(asn), ct).ConfigureAwait(false);
        return doc is not null && doc.RootElement.TryGetProperty("data", out var data)
               && data.TryGetProperty("holder", out var holder) && holder.ValueKind == JsonValueKind.String
            ? holder.GetString()
            : null;
    }

    /// <summary>Importe un fichier local (txt, P2P, netset… éventuellement en .gz) dans le cache.</summary>
    public async Task<SourceSnapshot> ImportFileAsync(BlocklistSource source, string filePath, CancellationToken ct = default)
    {
        byte[] data = await File.ReadAllBytesAsync(filePath, ct).ConfigureAwait(false);
        string text = DecodeText(data);
        await WriteCacheAsync(source, text, ct).ConfigureAwait(false);
        return Parse(source, new StringReader(text), DateTime.Now);
    }

    /// <summary>
    /// Lit une liste livrée avec le logiciel, directement dans son fichier (pas de cache).
    /// Le .gz est décompressé en flux, ligne par ligne : une liste de 150 Mo
    /// décompressée n'est jamais chargée en entier en mémoire.
    /// </summary>
    public static SourceSnapshot LoadBundled(BlocklistSource source) =>
        ReadBundled(source, (reader, date) => Parse(source, reader, date));

    /// <summary>Comme <see cref="LoadBundled"/>, pour une liste de domaines (format hosts).</summary>
    public static DomainSnapshot LoadBundledDomains(BlocklistSource source) =>
        ReadBundled(source, (reader, date) => DomainSnapshot.Parse(source, reader, date));

    private static T ReadBundled<T>(BlocklistSource source, Func<TextReader, DateTime, T> parse)
    {
        string path = source.FilePath ?? throw new ArgumentException("Pas une liste intégrée.", nameof(source));
        var date = File.GetLastWriteTime(path);
        using var file = File.OpenRead(path);
        int b1 = file.ReadByte(), b2 = file.ReadByte();
        file.Position = 0;

        if (b1 == 0x1F && b2 == 0x8B)
        {
            using var gzip = new GZipStream(file, CompressionMode.Decompress);
            using var reader = new StreamReader(gzip, Encoding.UTF8);
            return parse(reader, date);
        }
        if (b1 == 'P' && b2 == 'K')
        {
            using var zip = new ZipArchive(file, ZipArchiveMode.Read);
            var entry = zip.Entries.First(e => e.Length > 0);
            using var reader = new StreamReader(entry.Open(), Encoding.UTF8);
            return parse(reader, date);
        }
        using (var reader = new StreamReader(file, Encoding.UTF8))
            return parse(reader, date);
    }

    /// <summary>Télécharge une liste de domaines (hosts ou un domaine par ligne) et met le cache à jour.</summary>
    public async Task<DomainSnapshot> DownloadDomainsAsync(BlocklistSource source, CancellationToken ct = default)
    {
        byte[] data = await _http.GetByteArrayAsync(source.Url, ct).ConfigureAwait(false);
        string text = DecodeText(data);
        await WriteCacheAsync(source, text, ct).ConfigureAwait(false);
        return DomainSnapshot.Parse(source, new StringReader(text), DateTime.Now);
    }

    /// <summary>Liste de domaines depuis le cache (ou la copie livrée avec le logiciel), ou null si absente.</summary>
    public DomainSnapshot? LoadDomainsFromCache(BlocklistSource source)
    {
        string path = CachePath(source);
        if (!File.Exists(path) && !CopyFromSeed(source)) return null;
        using var reader = File.OpenText(path);
        return DomainSnapshot.Parse(source, reader, File.GetLastWriteTime(path));
    }

    /// <summary>Charge la source depuis le cache (ou la copie livrée avec le logiciel), ou null si absente.</summary>
    public SourceSnapshot? LoadFromCache(BlocklistSource source)
    {
        string path = CachePath(source);
        if (!File.Exists(path) && !CopyFromSeed(source)) return null;
        using var reader = File.OpenText(path);
        return Parse(source, reader, File.GetLastWriteTime(path));
    }

    /// <summary>Déjà dans le cache de ce PC (téléchargée, importée ou copiée depuis le cache initial).</summary>
    public bool IsCached(BlocklistSource source) => File.Exists(CachePath(source));

    /// <summary>Le cache ou la copie livrée avec le logiciel contient cette liste (lecture possible sans réseau).</summary>
    public bool HasLocalCopy(BlocklistSource source) => File.Exists(CachePath(source)) || File.Exists(SeedPath(source));

    private string SeedPath(BlocklistSource source) => Path.Combine(_seedDirectory, source.Id + ".txt.gz");

    /// <summary>
    /// Première utilisation d'une liste livrée avec le logiciel : décompressée dans le cache, avec la date
    /// de son téléchargement au build (elle sera donc mise à jour comme une liste téléchargée ce jour-là).
    /// </summary>
    private bool CopyFromSeed(BlocklistSource source)
    {
        string seed = SeedPath(source);
        if (!File.Exists(seed)) return false;
        try
        {
            string path = CachePath(source);
            string temp = path + ".tmp";
            using (var input = new GZipStream(File.OpenRead(seed), CompressionMode.Decompress))
            using (var output = File.Create(temp))
                input.CopyTo(output);
            File.Move(temp, path, overwrite: true);
            File.SetLastWriteTime(path, SeedDate(source.Id) ?? File.GetLastWriteTime(seed));
            return true;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return false; // copie abîmée : la liste sera téléchargée
        }
    }

    private DateTime? SeedDate(string id)
    {
        string file = Path.Combine(_seedDirectory, SeedDatesFile);
        if (!File.Exists(file)) return null;
        foreach (string line in File.ReadLines(file))
        {
            var parts = line.Split('	');
            if (parts.Length == 2 && parts[0] == id
                && DateTime.TryParse(parts[1], System.Globalization.CultureInfo.InvariantCulture,
                                     System.Globalization.DateTimeStyles.RoundtripKind, out var date))
                return date.ToLocalTime();
        }
        return null;
    }

    public void DeleteCache(BlocklistSource source)
    {
        string path = CachePath(source);
        if (File.Exists(path)) File.Delete(path);
    }

    /// <summary>
    /// Transforme les octets reçus en texte. On reconnaît le format à ses
    /// premiers octets ("nombre magique"), quelle que soit l'extension :
    /// gzip = 1F 8B, zip = "PK" 03 04. Pour un zip, on concatène tous les fichiers.
    /// </summary>
    public static string DecodeText(byte[] data)
    {
        if (data.Length >= 2 && data[0] == 0x1F && data[1] == 0x8B)
        {
            using var gzip = new GZipStream(new MemoryStream(data), CompressionMode.Decompress);
            using var output = new MemoryStream();
            gzip.CopyTo(output);
            return Encoding.UTF8.GetString(output.ToArray());
        }

        if (data.Length >= 4 && data[0] == 'P' && data[1] == 'K' && data[2] == 3 && data[3] == 4)
        {
            using var zip = new ZipArchive(new MemoryStream(data), ZipArchiveMode.Read);
            var text = new StringBuilder();
            foreach (var entry in zip.Entries.Where(e => e.Length > 0))
            {
                using var reader = new StreamReader(entry.Open(), Encoding.UTF8);
                text.AppendLine(reader.ReadToEnd());
            }
            return text.ToString();
        }

        return Encoding.UTF8.GetString(data);
    }

    public static SourceSnapshot Parse(BlocklistSource source, TextReader reader, DateTime? lastUpdated)
    {
        var v4 = new List<IpRange>();
        var v6 = new List<Ip6Range>();
        var names = new RangeNames.Builder();
        foreach (var entry in IpListParser.Parse(reader))
        {
            if (entry.Score < source.MinScore) continue;
            if (entry.Range6 is { } range6) v6.Add(range6);
            else
            {
                v4.Add(entry.Range);
                if (entry.Name is { } name) names.Add(entry.Range, name);
            }
        }

        return new SourceSnapshot
        {
            Source = source,
            Ranges = RangeSet.Build(v4),
            Ranges6 = RangeSet6.Build(v6),
            Names = names.Build(),
            LastUpdated = lastUpdated,
        };
    }

    /// <summary>
    /// Écrit d'abord dans un fichier temporaire : si le programme plante
    /// en plein milieu, l'ancien cache reste intact.
    /// </summary>
    private async Task WriteCacheAsync(BlocklistSource source, string text, CancellationToken ct)
    {
        string path = CachePath(source);
        string temp = path + ".tmp";
        await File.WriteAllTextAsync(temp, text, ct).ConfigureAwait(false);
        File.Move(temp, path, overwrite: true);
    }

    public void Dispose() => _http.Dispose();
}
