using System.Collections.ObjectModel;
using System.Net.NetworkInformation;
using System.Windows;
using NewGenPeerBlock.Core.Firewall;
using NewGenPeerBlock.Core.Net;
using NewGenPeerBlock.Core.Settings;

namespace NewGenPeerBlock.App.ViewModels;

/// <summary>
/// Carte « Coupe-circuit VPN » des paramètres. L'utilisateur choisit la carte réseau de son VPN et son serveur,
/// puis active : deux règles du pare-feu (IPv4, IPv6) coupent tout ce qui sortirait hors du VPN
/// (voir <see cref="VpnKillSwitch"/>). Jamais activé tout seul ; retiré à l'ouverture de session suivante,
/// comme le reste de la protection, pour qu'un redémarrage ne laisse jamais le PC sans Internet.
/// </summary>
public sealed class KillSwitchViewModel : ObservableObject
{
    private readonly AppSettings _settings;
    private readonly bool _isAdmin;
    private readonly Action _save;
    private readonly Action<string> _setStatus;
    private readonly VpnKillSwitchFirewall _firewall = new();
    private bool _engaged, _vpnUp, _busy;
    private string _serversError = "";
    private IReadOnlyList<string> _plannedInterfaces = [];

    public KillSwitchViewModel(AppSettings settings, bool isAdmin, Action save, Action<string> setStatus, Action<Exception> showError)
    {
        _settings = settings;
        _isAdmin = isAdmin;
        _save = save;
        _setStatus = setStatus;
        ToggleCommand = new RelayCommand(ToggleAsync, () => !_busy && (_engaged || CanEngage), showError);
        RefreshCommand = new RelayCommand(Refresh);
        // Windows prévient depuis un autre fil d'exécution : on repasse sur celui de la fenêtre.
        NetworkChange.NetworkAddressChanged += (_, _) => OnNetworkChanged();
        NetworkChange.NetworkAvailabilityChanged += (_, _) => OnNetworkChanged();
    }

    /// <summary>Le VPN vient de tomber alors que le coupe-circuit est en place (pour la notification).</summary>
    public event Action<string, string>? NoticeRaised;

    /// <summary>Le coupe-circuit a été posé ou retiré (la tâche de nettoyage au démarrage en dépend).</summary>
    public event Action? EngagedChanged;

    public ObservableCollection<NetworkAdapterInfo> Adapters { get; } = [];
    public RelayCommand ToggleCommand { get; }
    public RelayCommand RefreshCommand { get; }

    public bool IsAdmin => _isAdmin;
    public bool IsNotAdmin => !_isAdmin;

    public string Adapter
    {
        get => _settings.KillSwitchAdapter;
        set
        {
            // null : la liste déroulante se vide le temps de relire les cartes, ce n'est pas un choix de l'utilisateur
            if (value is null || _settings.KillSwitchAdapter == value) return;
            _settings.KillSwitchAdapter = value;
            _save();
            OnPropertyChanged();
            RefreshState();
        }
    }

    public string Servers
    {
        get => _settings.KillSwitchServers;
        set
        {
            value = (value ?? "").Trim();
            ServersError = VpnKillSwitch.TryParseServers(value, out _, out _, out string? error) ? "" : error!;
            if (_settings.KillSwitchServers == value) return;
            _settings.KillSwitchServers = value;
            _settings.KillSwitchServerAddresses = []; // résolues de nouveau à la prochaine activation
            _save();
            OnPropertyChanged();
            OnPropertyChanged(nameof(CanEngage));
        }
    }

    public string ServersError { get => _serversError; private set { if (Set(ref _serversError, value)) OnPropertyChanged(nameof(HasServersError)); } }
    public bool HasServersError => _serversError.Length > 0;

    public bool AllowLan
    {
        get => _settings.KillSwitchAllowLan;
        set
        {
            if (_settings.KillSwitchAllowLan == value) return;
            _settings.KillSwitchAllowLan = value;
            _save();
            OnPropertyChanged();
            if (_engaged) _ = ReEngageAsync(); // les règles suivent tout de suite
        }
    }

    public bool Engaged { get => _engaged; private set { if (Set(ref _engaged, value)) { RefreshState(); EngagedChanged?.Invoke(); } } }
    public bool VpnUp { get => _vpnUp; private set => Set(ref _vpnUp, value); }

    public bool CanEngage => _isAdmin && Adapter.Length > 0 && !HasServersError;
    public bool CanChangeSettings => !_engaged;

    public string ToggleText => _engaged ? "Retirer le coupe-circuit" : "Activer le coupe-circuit";

    /// <summary>« ok », « coupé », « éteint » : la couleur du bandeau d'état.</summary>
    public string StateKind => !_engaged ? "off" : _vpnUp ? "ok" : "cut";

    public string StateText => (_engaged, _vpnUp, Adapter.Length > 0) switch
    {
        (true, true, _) => $"Coupe-circuit en place, VPN « {Adapter} » connecté : tout passe par le VPN.",
        (true, false, _) => $"Coupe-circuit en place, VPN « {Adapter} » coupé : Internet est bloqué jusqu'à son retour.",
        (false, true, _) => $"VPN « {Adapter} » connecté. Coupe-circuit pas en place : si le VPN tombe, tes connexions passeront en clair.",
        (false, false, true) => $"VPN « {Adapter} » pas connecté. Coupe-circuit pas en place.",
        _ => "Choisis la carte réseau de ton VPN.",
    };

    /// <summary>Au démarrage : les règles sont-elles déjà là (posées plus tôt dans la session) ?</summary>
    public async Task InitializeAsync()
    {
        Refresh();
        try { Engaged = await Task.Run(_firewall.IsEngaged); }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.COMException) { }
        if (_engaged && _isAdmin) await ReEngageAsync(); // une carte a pu apparaître pendant que l'appli était fermée
    }

    /// <summary>Relit la liste des cartes réseau.</summary>
    public void Refresh()
    {
        var adapters = VpnKillSwitch.ListAdapters();
        string selected = Adapter;
        Adapters.Clear();
        foreach (var a in adapters) Adapters.Add(a);
        // la carte choisie reste dans la liste même quand le VPN est débranché (WireGuard la supprime)
        if (selected.Length > 0 && !adapters.Any(a => string.Equals(a.Name, selected, StringComparison.OrdinalIgnoreCase)))
            Adapters.Insert(0, new NetworkAdapterInfo(selected, "débranchée", false, true));
        if (selected.Length == 0 && adapters.FirstOrDefault(a => a.LooksLikeVpn) is { } guess) Adapter = guess.Name;
        OnPropertyChanged(nameof(Adapter));
        RefreshState();
    }

    private void RefreshState()
    {
        VpnUp = VpnKillSwitch.IsVpnUp(Adapters, Adapter);
        OnPropertyChanged(nameof(StateText));
        OnPropertyChanged(nameof(StateKind));
        OnPropertyChanged(nameof(ToggleText));
        OnPropertyChanged(nameof(CanEngage));
        OnPropertyChanged(nameof(CanChangeSettings));
    }

    private void OnNetworkChanged() =>
        Application.Current?.Dispatcher.BeginInvoke(new Action(async () =>
        {
            try { await OnNetworkChangedAsync(); }
            catch (Exception ex) { _setStatus("Coupe-circuit : " + ex.Message); }
        }));

    private async Task OnNetworkChangedAsync()
    {
        bool wasUp = _vpnUp;
        Refresh();
        if (!_engaged) return;
        if (wasUp && !_vpnUp)
            NoticeRaised?.Invoke("VPN coupé", $"Le VPN « {Adapter} » est tombé : le coupe-circuit bloque Internet jusqu'à son retour. Ton adresse IP ne fuit pas.");
        else if (!wasUp && _vpnUp)
            NoticeRaised?.Invoke("VPN revenu", $"Le VPN « {Adapter} » est de nouveau connecté.");

        // Une nouvelle carte (clé 4G, partage de connexion) doit être couverte elle aussi.
        var plan = await BuildPlanAsync(resolve: false);
        if (_isAdmin && plan.Interfaces.Except(_plannedInterfaces, StringComparer.OrdinalIgnoreCase).Any()) await ReEngageAsync();
    }

    private async Task ToggleAsync()
    {
        if (_engaged) await DisengageAsync(ask: true);
        else await EngageAsync();
    }

    private async Task EngageAsync()
    {
        if (!_isAdmin)
        {
            _setStatus("Le coupe-circuit modifie le pare-feu : relance NewGenPeerBlock en administrateur.");
            return;
        }
        _busy = true;
        try
        {
            var plan = await BuildPlanAsync(resolve: true);
            if (plan.IsEmpty)
            {
                MessageBox.Show("Aucune autre carte réseau que celle du VPN : il n'y a rien à couper.", "Coupe-circuit VPN", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }
            string warning = (VpnUp ? "" : $"\n\n⚠ Le VPN « {Adapter} » n'est pas connecté : Internet sera coupé tout de suite.")
                + (_settings.KillSwitchServerAddresses.Count == 0
                    ? "\n\n⚠ Aucun serveur VPN indiqué : si le VPN tombe, il ne pourra pas se reconnecter tant que le coupe-circuit est en place (sauf si son serveur est sur ton réseau local)."
                    : "");
            var answer = MessageBox.Show(
                "Activer le coupe-circuit VPN ?\n\n" +
                $"• Rien ne sortira par : {string.Join(", ", plan.Interfaces)}\n" +
                $"• Sauf vers : {(_settings.KillSwitchServerAddresses.Count == 0 ? "" : string.Join(", ", _settings.KillSwitchServerAddresses) + (AllowLan ? " et " : ""))}{(AllowLan ? "le réseau local" : "")}\n" +
                $"• Le trafic du VPN « {Adapter} » passe normalement.\n\n" +
                "Il reste en place si tu quittes l'appli, et il est retiré à la prochaine ouverture de session." + warning,
                "Coupe-circuit VPN", MessageBoxButton.OKCancel, warning.Length > 0 ? MessageBoxImage.Warning : MessageBoxImage.Question);
            if (answer != MessageBoxResult.OK) return;

            await Task.Run(() => _firewall.Engage(plan));
            _plannedInterfaces = plan.Interfaces;
            Engaged = true;
            _setStatus($"Coupe-circuit VPN en place sur {string.Join(", ", plan.Interfaces)}.");
        }
        finally
        {
            _busy = false;
        }
    }

    /// <summary>Retire le coupe-circuit. <paramref name="ask"/> : demander d'abord (pas pour « Tout désactiver »).</summary>
    public async Task DisengageAsync(bool ask)
    {
        if (!_engaged) return;
        if (!_isAdmin)
        {
            _setStatus("Retirer le coupe-circuit modifie le pare-feu : relance NewGenPeerBlock en administrateur.");
            return;
        }
        if (ask && MessageBox.Show("Retirer le coupe-circuit VPN ?\n\nSi le VPN tombe, tes connexions repasseront par ta connexion normale, en clair.",
                                   "Coupe-circuit VPN", MessageBoxButton.OKCancel, MessageBoxImage.Question) != MessageBoxResult.OK)
            return;
        _busy = true;
        try
        {
            await Task.Run(_firewall.Disengage);
            _plannedInterfaces = [];
            Engaged = false;
            _setStatus("Coupe-circuit VPN retiré.");
        }
        finally
        {
            _busy = false;
        }
    }

    /// <summary>Réécrit les règles avec l'état actuel (nouvelle carte, case « réseau local » changée).</summary>
    private async Task ReEngageAsync()
    {
        if (!_isAdmin) return;
        try
        {
            var plan = await BuildPlanAsync(resolve: false);
            if (plan.IsEmpty) return;
            await Task.Run(() => _firewall.Engage(plan));
            _plannedInterfaces = plan.Interfaces;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.COMException or UnauthorizedAccessException)
        {
            _setStatus("Coupe-circuit : impossible de mettre à jour les règles (" + ex.Message + ").");
        }
    }

    /// <summary>
    /// Le plan des règles. <paramref name="resolve"/> : retraduire les noms des serveurs en adresses (à l'activation,
    /// quand Internet marche) ; sinon les adresses déjà enregistrées servent.
    /// </summary>
    private async Task<KillSwitchPlan> BuildPlanAsync(bool resolve)
    {
        VpnKillSwitch.TryParseServers(Servers, out var addresses, out var names, out _);
        if (resolve || _settings.KillSwitchServerAddresses.Count == 0)
        {
            var resolved = new List<NetAddress>(addresses);
            foreach (string name in names)
            {
                try
                {
                    var ips = await System.Net.Dns.GetHostAddressesAsync(name).WaitAsync(TimeSpan.FromSeconds(5));
                    resolved.AddRange(ips.Select(ip => NetAddress.TryParse(ip.ToString(), out var a) ? a : (NetAddress?)null).OfType<NetAddress>());
                }
                catch (Exception ex) when (ex is System.Net.Sockets.SocketException or TimeoutException)
                {
                    _setStatus($"Coupe-circuit : le serveur « {name} » est introuvable, il ne sera pas laissé joignable.");
                }
            }
            if (resolved.Count > 0 || addresses.Count + names.Count == 0)
            {
                _settings.KillSwitchServerAddresses = resolved.Select(a => a.ToString()).Distinct().ToList();
                _save();
            }
        }
        var servers = _settings.KillSwitchServerAddresses
            .Select(s => NetAddress.TryParse(s, out var a) ? a : (NetAddress?)null).OfType<NetAddress>();
        var adapters = VpnKillSwitch.ListAdapters();
        return VpnKillSwitch.Plan(adapters, Adapter, AllowLan, servers);
    }
}
