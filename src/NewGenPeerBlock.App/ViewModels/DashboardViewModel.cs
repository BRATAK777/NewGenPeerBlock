using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Threading;
using NewGenPeerBlock.Core.Firewall;
using NewGenPeerBlock.Core.Lists;

namespace NewGenPeerBlock.App.ViewModels;

/// <summary>Une colonne du graphique « paquets bloqués par heure ».</summary>
/// <param name="Height">Hauteur de la barre en pixels (la plus haute fait <see cref="DashboardViewModel.ChartHeight"/>).</param>
/// <param name="ShowLabel">Une heure sur trois est écrite sous l'axe, pour que les libellés ne se chevauchent pas.</param>
public sealed record HourBar(string Label, int Count, double Height, string Tip, bool ShowLabel);

/// <summary>Une ligne d'un classement (listes, plages, programmes) : la barre occupe <see cref="Fill"/> de la largeur.</summary>
public sealed record BarRow(string Name, int Count, GridLength Fill, GridLength Rest);

/// <summary>
/// Onglet « Tableau de bord » : en un coup d'œil, ce que la protection a bloqué depuis le démarrage de l'appli
/// (d'après le journal du pare-feu, voir <see cref="BlockedPacketsViewModel"/>), et les listes périmées.
/// </summary>
public sealed class DashboardViewModel : ObservableObject
{
    public const double ChartHeight = 140;

    private readonly BlockedPacketsViewModel _packets;
    private readonly MonitoringViewModel _monitoring;
    private readonly DispatcherTimer _clock = new() { Interval = TimeSpan.FromMinutes(1) };
    private string _peakText = "";
    private string _protocolText = "";
    private bool _showAllStale;

    /// <summary>Alertes « listes périmées » montrées sans dérouler : les plus grosses.</summary>
    private const int StaleShown = 3;

    public DashboardViewModel(BlockedPacketsViewModel packets, MonitoringViewModel monitoring, IpListsViewModel ipLists)
    {
        _packets = packets;
        _monitoring = monitoring;
        StaleLists = ipLists.StaleLists;

        packets.StatsChanged += Refresh;
        packets.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(BlockedPacketsViewModel.Status)) OnPropertyChanged(nameof(PacketsStatus));
        };
        monitoring.Detections.CollectionChanged += (_, _) => OnPropertyChanged(nameof(DetectionCount));
        StaleLists.CollectionChanged += (_, _) => RefreshStale();
        ToggleStaleCommand = new RelayCommand(() => ShowAllStale = !ShowAllStale);
        RefreshStale();
        _clock.Tick += (_, _) => Refresh(); // l'heure tourne : le graphique glisse
        _clock.Start();
        Refresh();
    }

    private PacketStats Stats => _packets.Stats;

    public int Total => Stats.Total;
    public int DistinctAddresses => Stats.DistinctAddresses;
    public int DistinctProcesses => Stats.DistinctProcesses;
    public int DetectionCount => _monitoring.Detections.Count;
    public bool HasData => Stats.Total > 0;
    public bool HasNoData => !HasData;

    /// <summary>Pourquoi le tableau est vide (pas administrateur, protection éteinte…), repris de l'onglet Paquets bloqués.</summary>
    public string PacketsStatus => _packets.Status;

    public string PeakText { get => _peakText; private set => Set(ref _peakText, value); }
    public string ProtocolText { get => _protocolText; private set => Set(ref _protocolText, value); }

    public ObservableCollection<HourBar> Hours { get; } = [];
    public ObservableCollection<BarRow> TopLists { get; } = [];
    public ObservableCollection<BarRow> TopRanges { get; } = [];
    public ObservableCollection<BarRow> TopProcesses { get; } = [];
    public ObservableCollection<BarRow> TopCountries { get; } = [];

    /// <summary>Les pays de la carte, colorés selon le nombre de paquets bloqués vers eux.</summary>
    public IReadOnlyList<MapCountry> MapCountries { get; } = WorldMap.CreateCountries();

    public double MapWidth => WorldMap.Width;
    public double MapHeight => WorldMap.Height;

    /// <summary>« 12 pays · le plus visé : États-Unis (62 %) ».</summary>
    public string MapText { get => _mapText; private set => Set(ref _mapText, value); }
    private string _mapText = "";

    /// <summary>
    /// Vide quand tous les paquets ont un pays. Sinon, l'explication de l'écart avec les autres classements :
    /// les paquets comptés avant l'arrivée de la carte, ou avant le chargement des registres au démarrage, n'en ont pas.
    /// </summary>
    public string MapCoverageText { get => _mapCoverageText; private set { if (Set(ref _mapCoverageText, value)) OnPropertyChanged(nameof(HasMapCoverageText)); } }
    private string _mapCoverageText = "";
    public bool HasMapCoverageText => _mapCoverageText.Length > 0;

    /// <summary>« depuis le 4 décembre » : les compteurs sont gardés d'un lancement à l'autre.</summary>
    public string SinceText => Stats.Since is DateTime since ? $"depuis le {Core.Reports.HtmlReport.Date(since)}" : "";

    /// <summary>Les listes cochées qui bloquent des adresses d'Amazon, Google… (calculées par <see cref="IpListsViewModel"/>).</summary>
    public ObservableCollection<StaleOverlap> StaleLists { get; }
    public bool HasStaleLists => StaleLists.Count > 0;

    /// <summary>Ce qui est affiché : les <see cref="StaleShown"/> plus grosses alertes, ou toutes.</summary>
    public ObservableCollection<StaleOverlap> ShownStaleLists { get; } = [];

    public bool HasMoreStale => StaleLists.Count > StaleShown;
    public RelayCommand ToggleStaleCommand { get; }
    public string ToggleStaleText => ShowAllStale ? "Réduire" : $"Voir les {StaleLists.Count - StaleShown} autre(s)";

    public bool ShowAllStale
    {
        get => _showAllStale;
        set
        {
            if (Set(ref _showAllStale, value)) RefreshStale();
        }
    }

    private void RefreshStale()
    {
        ShownStaleLists.Clear();
        foreach (var overlap in StaleLists.Take(ShowAllStale ? int.MaxValue : StaleShown)) ShownStaleLists.Add(overlap);
        OnPropertyChanged(nameof(HasStaleLists));
        OnPropertyChanged(nameof(HasMoreStale));
        OnPropertyChanged(nameof(ToggleStaleText));
    }

    private void Refresh()
    {
        var hours = Stats.PerHour(DateTime.Now);
        int max = Math.Max(1, hours.Max(h => h.Count));
        Hours.Clear();
        for (int i = 0; i < hours.Count; i++)
        {
            var (hour, count) = hours[i];
            Hours.Add(new HourBar(
                $"{hour:HH} h",
                count,
                count == 0 ? 0 : Math.Max(3, ChartHeight * count / max), // une barre non vide reste visible
                $"{hour:HH} h – {hour.AddHours(1):HH} h : {count:N0} paquet(s) bloqué(s)",
                (hours.Count - 1 - i) % 3 == 0));
        }
        var peak = hours.MaxBy(h => h.Count);
        PeakText = peak.Count == 0 ? "Rien de bloqué ces 24 dernières heures." : $"Pic : {peak.Count:N0} paquet(s) entre {peak.Hour:HH} h et {peak.Hour.AddHours(1):HH} h";

        Fill(TopLists, Stats.TopLists());
        Fill(TopRanges, Stats.TopRanges());
        Fill(TopProcesses, Stats.TopProcesses());
        Fill(TopCountries, Stats.TopCountries().Select(c => (WorldMap.NameOf(c.Name), c.Count)).ToList());
        RefreshMap();

        var protocols = Stats.Protocols();
        ProtocolText = protocols.Count == 0 ? "" :
            string.Join(" · ", protocols.Select(p => $"{p.Name} {p.Count:N0}")) +
            $"  —  {Stats.Outgoing:N0} sortant(s), {Stats.Total - Stats.Outgoing:N0} entrant(s)";

        OnPropertyChanged(nameof(Total));
        OnPropertyChanged(nameof(DistinctAddresses));
        OnPropertyChanged(nameof(DistinctProcesses));
        OnPropertyChanged(nameof(HasData));
        OnPropertyChanged(nameof(HasNoData));
        OnPropertyChanged(nameof(SinceText));
    }

    /// <summary>
    /// Une seule couleur (l'accent du thème), plus ou moins opaque : échelle logarithmique, sinon le premier pays
    /// (souvent les États-Unis) écrase tous les autres. Un pays sans paquet reste neutre.
    /// </summary>
    private void RefreshMap()
    {
        var counts = Stats.Countries;
        int max = counts.Count == 0 ? 0 : counts.Values.Max();
        foreach (var country in MapCountries)
        {
            int count = counts.GetValueOrDefault(country.Code);
            country.Count = count;
            country.Level = count == 0 ? 0 : 0.25 + 0.75 * Math.Log(1 + count) / Math.Log(1 + Math.Max(1, max));
        }
        var top = Stats.TopCountries(1);
        int total = counts.Values.Sum();
        MapText = counts.Count == 0
            ? "Aucun pays pour l'instant : la carte se remplit avec les paquets bloqués."
            : $"{counts.Count} pays · le plus visé : {WorldMap.NameOf(top[0].Name)} ({100.0 * top[0].Count / Math.Max(1, total):0} %)";
        MapCoverageText = total >= Stats.Total ? ""
            : $"{total:N0} paquet(s) sur {Stats.Total:N0} ont un pays : ceux bloqués avant l'arrivée de la carte, ou dans les premières secondes après le démarrage (registres pas encore chargés), n'en ont pas.";
    }

    /// <summary>Barres proportionnelles au premier du classement (qui prend toute la largeur).</summary>
    private static void Fill(ObservableCollection<BarRow> rows, IReadOnlyList<(string Name, int Count)> top)
    {
        rows.Clear();
        if (top.Count == 0) return;
        double max = top[0].Count;
        foreach (var (name, count) in top)
        {
            double share = count / max;
            rows.Add(new BarRow(name, count, new GridLength(share, GridUnitType.Star), new GridLength(1 - share, GridUnitType.Star)));
        }
    }
}
