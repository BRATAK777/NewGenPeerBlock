using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Threading;
using NewGenPeerBlock.Core.Dns;
using NewGenPeerBlock.Core.Lists;
using NewGenPeerBlock.Core.Monitoring;
using NewGenPeerBlock.Core.Net;
using NewGenPeerBlock.Core.Settings;

namespace NewGenPeerBlock.App.ViewModels;

/// <summary>
/// Onglet « Connexions » et journal des détections : toutes les connexions TCP de la machine toutes les
/// 3 secondes, en rouge celles qui visent une IP listée. Fonctionne sans droits administrateur.
/// </summary>
public sealed class MonitoringViewModel : ObservableObject
{
    private readonly ConnectionMonitor _monitor = new();
    private readonly DetectionLog _log = new(AppPaths.DetectionLogFile);
    private readonly DispatcherTimer _scanTimer = new() { Interval = TimeSpan.FromSeconds(3) };
    private readonly Func<ThreatDatabase> _database;
    private readonly Func<IpSet> _whitelist;
    private readonly Func<bool> _blockingActive;
    private readonly Action<string> _setStatus;
    private readonly DomainNames _names;

    private bool _scanning;
    private bool _onlySuspicious;
    private int _connectionCount;
    private int _suspiciousCount;

    /// <param name="database">Les listes d'IP chargées.</param>
    /// <param name="whitelist">Adresses jamais bloquées (pas signalées non plus).</param>
    /// <param name="blockingActive">Le pare-feu bloque : la détection est notée « bloquée » dans le journal.</param>
    public MonitoringViewModel(Func<ThreatDatabase> database, Func<IpSet> whitelist, Func<bool> blockingActive, Action<string> setStatus,
                               DomainNames names)
    {
        _names = names;
        _database = database;
        _whitelist = whitelist;
        _blockingActive = blockingActive;
        _setStatus = setStatus;
        OpenHistoryCommand = new RelayCommand(OpenHistory, onError: ex => MessageBox.Show(ex.Message, "Historique"));
        ClearLogCommand = new RelayCommand(() => Detections.Clear());
        Detections.CollectionChanged += (_, _) => OnPropertyChanged(nameof(HasNoAlerts));
        _scanTimer.Tick += async (_, _) => await ScanAsync();
    }

    public ObservableCollection<ConnectionViewModel> Connections { get; } = [];
    public ObservableCollection<Detection> Detections { get; } = [];

    /// <summary>Onglet Alertes vide : un message explique pourquoi (et que c'est bon signe si la protection est activée).</summary>
    public bool HasNoAlerts => Detections.Count == 0;

    /// <summary>
    /// Les programmes vus en train de parler à un service de DNS chiffré (DoH, DoT) : leurs recherches de noms ne
    /// passent pas par le filtre DNS, qui ne peut donc rien bloquer pour eux. Le plus récent en haut.
    /// </summary>
    public ObservableCollection<EncryptedDnsUser> EncryptedDnsUsers { get; } = [];
    public bool HasEncryptedDnsUsers => EncryptedDnsUsers.Count > 0;
    public bool HasNoEncryptedDnsUsers => EncryptedDnsUsers.Count == 0;

    public RelayCommand OpenHistoryCommand { get; }
    public RelayCommand ClearLogCommand { get; }

    /// <summary>Déclenché à chaque nouvelle connexion vers une IP listée (pour les notifications).</summary>
    public event Action<Detection>? DetectionRaised;

    public bool OnlySuspicious
    {
        get => _onlySuspicious;
        set
        {
            if (!Set(ref _onlySuspicious, value)) return;
            Connections.Clear();
            _ = ScanAsync();
        }
    }

    public int ConnectionCount { get => _connectionCount; private set => Set(ref _connectionCount, value); }
    public int SuspiciousCount { get => _suspiciousCount; private set => Set(ref _suspiciousCount, value); }

    /// <summary>Premier relevé tout de suite, puis toutes les 3 secondes.</summary>
    public async Task StartAsync()
    {
        _scanTimer.Start();
        await ScanAsync();
    }

    public void Stop() => _scanTimer.Stop();

    /// <summary>La liste blanche a changé : les lignes sont recalculées (une adresse autorisée n'est plus en rouge).</summary>
    public void Refresh()
    {
        Connections.Clear();
        _ = ScanAsync();
    }

    /// <summary>Un relevé : la liste est mise à jour en place (pas de clignotement), les nouvelles détections journalisées.</summary>
    public async Task ScanAsync()
    {
        if (_scanning) return;
        _scanning = true;
        try
        {
            var database = _database();
            var whitelist = _whitelist();
            var scan = await Task.Run(() =>
            {
                _names.ReadWindowsCache(); // les noms des sites ouverts depuis le dernier relevé
                return _monitor.GetActiveConnections()
                    .Select(c => (Info: c, Lists: whitelist.Contains(c.RemoteAddress) ? "" : database.Describe(c.RemoteAddress)))
                    .ToList();
            });

            var seen = new HashSet<string>();
            var existing = Connections.ToDictionary(c => c.Key);
            int suspicious = 0;

            foreach (var (info, lists) in scan)
            {
                string key = ConnectionViewModel.KeyOf(info);
                seen.Add(key);

                if (EncryptedDns.Identify(info.RemoteAddress, info.RemotePort) is { } service) NoteEncryptedDns(info.ProcessName, service);

                string domain = _names.Find(info.RemoteAddress)?.Text ?? "";
                if (lists.Length > 0)
                {
                    suspicious++;
                    if (domain.Length == 0) _names.Resolve(info.RemoteAddress); // DNS inverse pour les connexions suspectes seulement
                    var detection = _log.Record(info, lists.Split(", "), _blockingActive());
                    if (detection is not null)
                    {
                        detection = detection with { Domain = domain };
                        Detections.Insert(0, detection);
                        DetectionRaised?.Invoke(detection);
                        _setStatus($"⚠ {info.ProcessName} → {info.RemoteAddress} est listée dans : {lists}");
                    }
                }

                if (OnlySuspicious && lists.Length == 0) continue;

                if (existing.TryGetValue(key, out var vm))
                {
                    vm.State = info.State;
                    if (domain.Length > 0) vm.Domain = domain;
                }
                else
                {
                    var row = new ConnectionViewModel(info, lists) { Domain = domain };
                    if (row.IsSuspicious) Connections.Insert(0, row);
                    else Connections.Add(row);
                }
            }

            foreach (var gone in Connections.Where(c => !seen.Contains(c.Key)).ToList())
                Connections.Remove(gone);

            ConnectionCount = scan.Count;
            SuspiciousCount = suspicious;
        }
        catch (Exception ex)
        {
            _setStatus("Surveillance : " + ex.Message);
        }
        finally
        {
            _scanning = false;
        }
    }

    private static void OpenHistory()
    {
        if (!File.Exists(AppPaths.DetectionLogFile))
        {
            MessageBox.Show("Aucune détection enregistrée pour l'instant.", "Historique");
            return;
        }
        Process.Start(new ProcessStartInfo(AppPaths.DetectionLogFile) { UseShellExecute = true });
    }

    private void NoteEncryptedDns(string process, string service)
    {
        var existing = EncryptedDnsUsers.FirstOrDefault(u => u.Process == process && u.Service == service);
        if (existing is not null) EncryptedDnsUsers.Remove(existing);
        EncryptedDnsUsers.Insert(0, new EncryptedDnsUser(process.Length == 0 ? "(programme inconnu)" : process, service, DateTime.Now));
        while (EncryptedDnsUsers.Count > 20) EncryptedDnsUsers.RemoveAt(EncryptedDnsUsers.Count - 1);
        OnPropertyChanged(nameof(HasEncryptedDnsUsers));
        OnPropertyChanged(nameof(HasNoEncryptedDnsUsers));
    }
}

/// <summary>Un programme qui utilise le DNS chiffré (vu à <paramref name="LastSeen"/>).</summary>
public sealed record EncryptedDnsUser(string Process, string Service, DateTime LastSeen)
{
    public string TimeText => LastSeen.ToString("HH:mm:ss");
}
