using System.Globalization;
using System.Text.Json;

namespace NewGenPeerBlock.Core.Firewall;

/// <summary>
/// Les chiffres du tableau de bord, calculés au fil des paquets bloqués par nos listes :
/// combien, quand (par heure), par quelles listes, vers quelles plages, quels pays et domaines, pour quels programmes.
/// Rien n'est gardé ligne par ligne : seulement des compteurs, donc pas de limite de taille.
/// Ils sont enregistrés sur disque (<see cref="Save"/>) : le tableau de bord ne repart pas de zéro au redémarrage.
/// </summary>
public sealed class PacketStats
{
    /// <summary>Les compteurs par heure plus vieux sont oubliés à l'enregistrement.</summary>
    public const int KeptDays = 31;

    /// <summary>Au-delà, les adresses distinctes ne sont plus retenues une par une (le compte reste juste jusque-là).</summary>
    public const int MaxAddresses = 100_000;

    private const string HourFormat = "yyyy-MM-dd'T'HH";
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = false };

    private readonly Dictionary<DateTime, int> _perHour = [];
    private readonly Dictionary<string, int> _lists = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _ranges = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _processes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _protocols = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _countries = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, int> _domains = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _addresses = [];

    public int Total { get; private set; }
    public int Outgoing { get; private set; }
    public int DistinctAddresses => _addresses.Count;
    public int DistinctProcesses => _processes.Count;

    /// <summary>Le premier paquet compté (null tant que rien n'a été bloqué) : « depuis le 4 décembre ».</summary>
    public DateTime? Since { get; private set; }

    /// <summary>
    /// Compte un paquet. <paramref name="description"/> : la ligne de <c>ThreatDatabase.Describe</c>,
    /// « level1, Government · Central Intelligence Agency / FBI ». <paramref name="country"/> : code ISO (« US »),
    /// <paramref name="domain"/> : nom de domaine s'il est connu.
    /// </summary>
    public void Add(DateTime time, string description, string process, string protocol, bool outgoing, string remoteAddress,
                    string? country = null, string? domain = null)
    {
        Total++;
        if (outgoing) Outgoing++;
        if (Since is null || time < Since) Since = time; // le plus ancien, même si les paquets arrivent dans le désordre
        Increment(_perHour, new DateTime(time.Year, time.Month, time.Day, time.Hour, 0, 0));
        Increment(_protocols, protocol);
        if (process.Length > 0) Increment(_processes, process);
        if (!string.IsNullOrEmpty(country)) Increment(_countries, country);
        if (!string.IsNullOrEmpty(domain)) Increment(_domains, domain);
        if (_addresses.Count < MaxAddresses) _addresses.Add(remoteAddress);

        var (lists, names) = Split(description);
        foreach (string list in lists) Increment(_lists, list);
        foreach (string name in names) Increment(_ranges, name);
    }

    public void Clear()
    {
        _perHour.Clear();
        _lists.Clear();
        _ranges.Clear();
        _processes.Clear();
        _protocols.Clear();
        _countries.Clear();
        _domains.Clear();
        _addresses.Clear();
        Total = Outgoing = 0;
        Since = null;
    }

    /// <summary>Les <paramref name="hours"/> dernières heures, de la plus ancienne à l'heure en cours (0 quand rien n'a été bloqué).</summary>
    public IReadOnlyList<(DateTime Hour, int Count)> PerHour(DateTime now, int hours = 24)
    {
        var current = new DateTime(now.Year, now.Month, now.Day, now.Hour, 0, 0);
        return Enumerable.Range(0, hours)
            .Select(i => current.AddHours(i - hours + 1))
            .Select(h => (h, _perHour.GetValueOrDefault(h)))
            .ToList();
    }

    /// <summary>Les <paramref name="days"/> derniers jours, du plus ancien à aujourd'hui (pour le rapport).</summary>
    public IReadOnlyList<(DateTime Day, int Count)> PerDay(DateTime now, int days = 7) =>
        Enumerable.Range(0, days)
            .Select(i => now.Date.AddDays(i - days + 1))
            .Select(d => (d, _perHour.Where(h => h.Key.Date == d).Sum(h => h.Value)))
            .ToList();

    public IReadOnlyList<(string Name, int Count)> TopLists(int count = 5) => Top(_lists, count);
    public IReadOnlyList<(string Name, int Count)> TopRanges(int count = 5) => Top(_ranges, count);
    public IReadOnlyList<(string Name, int Count)> TopProcesses(int count = 5) => Top(_processes, count);
    public IReadOnlyList<(string Name, int Count)> TopCountries(int count = 5) => Top(_countries, count);
    public IReadOnlyList<(string Name, int Count)> TopDomains(int count = 5) => Top(_domains, count);
    public IReadOnlyList<(string Name, int Count)> Protocols() => Top(_protocols, int.MaxValue);

    /// <summary>Paquets bloqués par pays (code ISO → nombre), pour la carte.</summary>
    public IReadOnlyDictionary<string, int> Countries => _countries;

    /// <summary>« a, b · X / Y » → listes [a, b], noms [X, Y].</summary>
    public static (string[] Lists, string[] Names) Split(string description)
    {
        int dot = description.IndexOf(" · ", StringComparison.Ordinal);
        string lists = dot < 0 ? description : description[..dot];
        string names = dot < 0 ? "" : description[(dot + 3)..];
        return (lists.Split(", ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
                names.Split(" / ", StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries));
    }

    // ---- Enregistrement ----

    /// <summary>Ce qui est écrit dans le fichier JSON.</summary>
    public sealed class Snapshot
    {
        public int Total { get; set; }
        public int Outgoing { get; set; }
        public DateTime? Since { get; set; }
        public Dictionary<string, int> PerHour { get; set; } = [];
        public Dictionary<string, int> Lists { get; set; } = [];
        public Dictionary<string, int> Ranges { get; set; } = [];
        public Dictionary<string, int> Processes { get; set; } = [];
        public Dictionary<string, int> Protocols { get; set; } = [];
        public Dictionary<string, int> Countries { get; set; } = [];
        public Dictionary<string, int> Domains { get; set; } = [];
        public List<string> Addresses { get; set; } = [];
    }

    /// <summary>Écrit les compteurs (les heures de plus de <see cref="KeptDays"/> jours sont oubliées). Fichier ouvert ailleurs : on réessaiera.</summary>
    public void Save(string path, DateTime now)
    {
        var cutoff = now.AddDays(-KeptDays);
        foreach (var old in _perHour.Keys.Where(h => h < cutoff).ToList()) _perHour.Remove(old);
        var snapshot = new Snapshot
        {
            Total = Total, Outgoing = Outgoing, Since = Since,
            PerHour = _perHour.ToDictionary(h => h.Key.ToString(HourFormat, CultureInfo.InvariantCulture), h => h.Value),
            Lists = new(_lists), Ranges = new(_ranges), Processes = new(_processes), Protocols = new(_protocols),
            Countries = new(_countries), Domains = new(_domains), Addresses = [.. _addresses],
        };
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            string temp = path + ".tmp";
            File.WriteAllText(temp, JsonSerializer.Serialize(snapshot, JsonOptions));
            File.Move(temp, path, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    /// <summary>Relit les compteurs enregistrés (fichier absent ou abîmé : compteurs vides).</summary>
    public void Load(string path)
    {
        Snapshot? s;
        try
        {
            if (!File.Exists(path)) return;
            s = JsonSerializer.Deserialize<Snapshot>(File.ReadAllText(path));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return;
        }
        if (s is null) return;
        Clear();
        Total = s.Total;
        Outgoing = s.Outgoing;
        Since = s.Since;
        foreach (var (hour, count) in s.PerHour)
            if (DateTime.TryParseExact(hour, HourFormat, CultureInfo.InvariantCulture, DateTimeStyles.None, out var h)) _perHour[h] = count;
        Copy(s.Lists, _lists);
        Copy(s.Ranges, _ranges);
        Copy(s.Processes, _processes);
        Copy(s.Protocols, _protocols);
        Copy(s.Countries, _countries);
        Copy(s.Domains, _domains);
        _addresses.UnionWith(s.Addresses.Take(MaxAddresses));
    }

    private static void Copy(Dictionary<string, int>? from, Dictionary<string, int> to)
    {
        if (from is null) return;
        foreach (var (key, value) in from) to[key] = value;
    }

    private static IReadOnlyList<(string Name, int Count)> Top(Dictionary<string, int> counts, int count) =>
        counts.OrderByDescending(c => c.Value).ThenBy(c => c.Key, StringComparer.CurrentCultureIgnoreCase)
              .Take(count).Select(c => (c.Key, c.Value)).ToList();

    private static void Increment<TKey>(Dictionary<TKey, int> counts, TKey key) where TKey : notnull =>
        counts[key] = counts.GetValueOrDefault(key) + 1;
}
