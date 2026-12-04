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

        var protocols = Stats.Protocols();
        ProtocolText = protocols.Count == 0 ? "" :
            string.Join(" · ", protocols.Select(p => $"{p.Name} {p.Count:N0}")) +
            $"  —  {Stats.Outgoing:N0} sortant(s), {Stats.Total - Stats.Outgoing:N0} entrant(s)";

        OnPropertyChanged(nameof(Total));
        OnPropertyChanged(nameof(DistinctAddresses));
        OnPropertyChanged(nameof(DistinctProcesses));
        OnPropertyChanged(nameof(HasData));
        OnPropertyChanged(nameof(HasNoData));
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
