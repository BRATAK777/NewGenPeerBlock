using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows.Threading;
using NewGenPeerBlock.Core.Firewall;
using NewGenPeerBlock.Core.Lists;
using NewGenPeerBlock.Core.Net;
using NewGenPeerBlock.Core.Settings;

namespace NewGenPeerBlock.App.ViewModels;

/// <summary>Une ligne de l'onglet « Paquets bloqués ».</summary>
public sealed record BlockedPacketRow(DateTime Time, string Direction, string Protocol, string Remote, string RemoteIp,
                                      string LocalPort, string Process, string Lists) : INotifyPropertyChanged
{
    private string _domain = "";

    public NetAddress Address { get; init; }

    /// <summary>Code ISO du pays de l'adresse (« US »), d'après les registres Internet ; vide si inconnu.</summary>
    public string Country { get; init; } = "";

    /// <summary>Nom du pays pour la colonne « Pays ».</summary>
    public string CountryName => Country.Length == 0 ? "" : WorldMap.NameOf(Country);

    /// <summary>Le nom de domaine de l'adresse (« www.fbi.gov »), rempli dès qu'il est connu, parfois après coup.</summary>
    public string Domain
    {
        get => _domain;
        set
        {
            if (_domain == value) return;
            _domain = value;
            PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(nameof(Domain)));
        }
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    /// <summary>Bloqué par une de nos listes (sinon : refusé par Windows pour une autre raison).</summary>
    public bool IsOurs => Lists.Length > 0;
    public string TimeText => Time.ToString("HH:mm:ss");
}

/// <summary>
/// Onglet « Paquets bloqués » : la preuve que le blocage a eu lieu. Le pare-feu Windows note chaque paquet
/// qu'il refuse dans <c>pfirewall.log</c> (allumé avec la protection, voir <see cref="FirewallLogging"/>) ;
/// on lit ce fichier toutes les 2 secondes et on retrouve, pour chaque adresse, la liste et le nom de la plage
/// (« level1 · FBI »). Contrairement à l'onglet Connexions, on voit aussi l'UDP et les paquets entrants.
/// Lire ce journal demande les droits administrateur.
/// </summary>
public sealed class BlockedPacketsViewModel : ObservableObject
{
    private const int MaxRows = 500;
    private const string Outgoing = "Sortant";

    private readonly Func<ThreatDatabase> _database;
    private readonly Func<bool> _loggingEnabled;
    private readonly bool _isAdmin;
    private readonly DomainNames _names;
    private readonly Func<NetAddress, string?> _countryOf;
    private readonly DispatcherTimer _saveTimer = new() { Interval = TimeSpan.FromSeconds(30) };
    private bool _fillPending;
    private bool _statsDirty;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromSeconds(2) };
    private readonly Dictionary<int, string> _processNames = [];
    private readonly List<BlockedPacketRow> _others = []; // refusés par Windows, montrés seulement sur demande

    private FirewallLogReader? _reader;
    private bool _reading;
    private bool _showOthers;
    private int _ourCount;
    private int _otherCount;
    private string? _error;

    public BlockedPacketsViewModel(Func<ThreatDatabase> database, Func<bool> loggingEnabled, bool isAdmin, DomainNames names,
                                   Func<NetAddress, string?> countryOf)
    {
        _names = names;
        _countryOf = countryOf;
        // Les compteurs du tableau de bord reprennent là où ils en étaient (enregistrés toutes les 30 s et à la fermeture).
        Stats.Load(AppPaths.StatsFile);
        OurCount = Stats.Total;
        _saveTimer.Tick += (_, _) => SaveStats();
        // Un nom arrive après coup (cache de Windows, DNS inverse) : les lignes encore sans nom sont complétées.
        var dispatcher = System.Windows.Application.Current?.Dispatcher;
        names.Updated += () =>
        {
            if (_fillPending || dispatcher is null) return;
            _fillPending = true;
            dispatcher.BeginInvoke(FillDomains, DispatcherPriority.Background);
        };
        _database = database;
        _loggingEnabled = loggingEnabled;
        _isAdmin = isAdmin;
        ClearCommand = new RelayCommand(Clear);
        _timer.Tick += async (_, _) => await ReadAsync();
    }

    public ObservableCollection<BlockedPacketRow> Packets { get; } = [];

    public RelayCommand ClearCommand { get; }

    /// <summary>Les compteurs du tableau de bord (paquets bloqués par nos listes seulement).</summary>
    public PacketStats Stats { get; } = new();

    /// <summary>De nouveaux paquets ont été comptés, ou le journal a été effacé.</summary>
    public event Action? StatsChanged;

    /// <summary>Des paquets viennent d'être bloqués par nos listes (pour la notification et le clignotement de l'icône).</summary>
    public event Action<IReadOnlyList<BlockedPacketRow>>? PacketsBlocked;

    /// <summary>Montrer aussi les paquets refusés par Windows pour d'autres raisons (règles par défaut, autres logiciels).</summary>
    public bool ShowOthers
    {
        get => _showOthers;
        set
        {
            if (!Set(ref _showOthers, value)) return;
            Packets.Clear();
            foreach (var row in _ours.Concat(value ? _others : []).OrderByDescending(r => r.Time).Take(MaxRows))
                Packets.Add(row);
        }
    }

    private readonly List<BlockedPacketRow> _ours = [];

    public int OurCount { get => _ourCount; private set => Set(ref _ourCount, value); }

    /// <summary>Ce que l'onglet fait en ce moment, ou pourquoi il ne montre rien.</summary>
    public string Status =>
        !_isAdmin ? "Lire le journal du pare-feu demande les droits administrateur : « Relancer en administrateur » en haut."
        : !_loggingEnabled() ? "Le journal s'allume avec la protection : active-la pour voir les paquets bloqués par tes listes."
        : _error is not null ? "Journal du pare-feu illisible : " + _error
        : $"{_ourCount:N0} paquet(s) bloqué(s) par tes listes · {_otherCount:N0} autre(s) refusé(s) par Windows · {_reader?.Path}";

    public void Start()
    {
        _timer.Start();
        _saveTimer.Start();
        _ = ReadAsync();
    }

    public void Stop()
    {
        _timer.Stop();
        _saveTimer.Stop();
        SaveStats();
    }

    private void SaveStats()
    {
        if (!_statsDirty) return;
        _statsDirty = false;
        Stats.Save(AppPaths.StatsFile, DateTime.Now);
    }

    private void Clear()
    {
        _ours.Clear();
        _others.Clear();
        Packets.Clear();
        OurCount = 0;
        _otherCount = 0;
        Stats.Clear();
        _statsDirty = true;
        SaveStats();
        StatsChanged?.Invoke();
        OnPropertyChanged(nameof(Status));
    }

    private async Task ReadAsync()
    {
        if (_reading) return;
        if (!_isAdmin || !_loggingEnabled())
        {
            OnPropertyChanged(nameof(Status));
            return;
        }
        _reading = true;
        try
        {
            var database = _database();
            var rows = await Task.Run(() =>
            {
                _reader ??= new FirewallLogReader(FindLogFile());
                var packets = _reader.ReadNew().ToList();
                if (packets.Count > 0) _names.ReadWindowsCache();
                return packets.Select(p => new BlockedPacketRow(
                        p.Time,
                        p.Outgoing ? Outgoing : "Entrant",
                        p.Protocol,
                        p.RemotePort is int port ? p.Remote.WithPort(port) : p.Remote.ToString(),
                        p.Remote.ToString(),
                        p.LocalPort?.ToString() ?? "",
                        p.ProcessId is int pid ? ProcessName(pid) : "",
                        database.Describe(p.Remote))
                    {
                        Address = p.Remote,
                        Domain = _names.Find(p.Remote)?.Text ?? "",
                        Country = _countryOf(p.Remote) ?? "",
                    })
                    .ToList();
            });
            _error = null;
            foreach (var row in rows)
            {
                var list = row.IsOurs ? _ours : _others;
                list.Add(row);
                if (list.Count > MaxRows) list.RemoveAt(0);
                if (row.IsOurs)
                {
                    if (row.Domain.Length == 0) _names.Resolve(row.Address);
                    OurCount++;
                    Stats.Add(row.Time, row.Lists, row.Process, row.Protocol, row.Direction == Outgoing, row.RemoteIp,
                              row.Country, row.Domain.StartsWith('≈') ? null : row.Domain);
                    _statsDirty = true;
                }
                else _otherCount++;
                if (row.IsOurs || ShowOthers)
                {
                    Packets.Insert(0, row);
                    if (Packets.Count > MaxRows) Packets.RemoveAt(Packets.Count - 1);
                }
            }
            var ours = rows.Where(r => r.IsOurs).ToList();
            if (ours.Count > 0)
            {
                StatsChanged?.Invoke();
                PacketsBlocked?.Invoke(ours);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            _error = ex.Message;
        }
        finally
        {
            _reading = false;
            OnPropertyChanged(nameof(Status));
        }
    }

    /// <summary>Complète le nom de domaine des lignes qui n'en avaient pas encore.</summary>
    private void FillDomains()
    {
        _fillPending = false;
        foreach (var row in _ours.Concat(_others).Where(r => r.Domain.Length == 0))
            if (_names.Find(row.Address) is { } name) row.Domain = name.Text;
    }

    /// <summary>Le fichier réglé dans le pare-feu (le même pour les trois profils d'habitude), sinon celui de Windows par défaut.</summary>
    private static string FindLogFile()
    {
        try
        {
            return FirewallLogging.LogFiles().FirstOrDefault() ?? FirewallLogging.DefaultLogFile;
        }
        catch (InvalidOperationException)
        {
            return FirewallLogging.DefaultLogFile;
        }
    }

    /// <summary>Le nom du programme d'après son numéro (gardé : le programme peut s'être fermé depuis).</summary>
    private string ProcessName(int pid)
    {
        lock (_processNames)
        {
            if (_processNames.TryGetValue(pid, out string? name)) return name;
            try
            {
                using var process = Process.GetProcessById(pid);
                name = pid == 4 ? "System" : process.ProcessName;
            }
            catch (ArgumentException)
            {
                name = $"PID {pid}";
            }
            _processNames[pid] = name;
            return name;
        }
    }
}
