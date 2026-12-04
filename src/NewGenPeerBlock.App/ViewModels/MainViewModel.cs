using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Windows;
using NewGenPeerBlock.Core.Dns;
using NewGenPeerBlock.Core.Firewall;
using NewGenPeerBlock.Core.Lists;
using NewGenPeerBlock.Core.Monitoring;
using NewGenPeerBlock.Core.Net;
using NewGenPeerBlock.Core.Reports;
using NewGenPeerBlock.Core.Settings;

namespace NewGenPeerBlock.App.ViewModels;

/// <summary>
/// La fenêtre principale. Chaque partie a son ViewModel :
/// <list type="bullet">
/// <item><see cref="IpLists"/> : listes d'adresses IP, base de menaces, seuil, « Vérifier une IP »</item>
/// <item><see cref="Firewall"/> : règles du pare-feu Windows (blocage des IP)</item>
/// <item><see cref="Domains"/> : listes de domaines et filtre DNS (blocage des noms)</item>
/// <item><see cref="Profiles"/> : profils qui cochent les listes d'un coup</item>
/// <item><see cref="Monitoring"/> : connexions en direct et journal des détections</item>
/// <item><see cref="Packets"/> : paquets réellement bloqués, d'après le journal du pare-feu</item>
/// <item><see cref="Whitelist"/> et <see cref="Settings"/> : onglets « Liste blanche » et « Paramètres »</item>
/// </list>
/// Celui-ci les relie : l'interrupteur unique de protection (pare-feu + filtre DNS), la mise à jour des listes,
/// le bandeau des changements en attente, la barre de chargement et la relance en administrateur.
/// </summary>
public sealed class MainViewModel : ObservableObject, IDisposable
{
    private readonly AppSettings _settings = AppSettings.Load(AppPaths.SettingsFile);
    private readonly BlocklistCollector _collector = new(AppPaths.CacheDirectory);

    private bool _isBusy;
    private int _selectedTab;
    private string _statusMessage = "Démarrage…";
    private bool? _protectionWas;

    /// <summary>
    /// Toutes les 20 s : fin du « web autorisé 15 min », mise à jour des listes devenues trop vieilles (selon le réglage)
    /// et nettoyage quotidien de l'historique des détections.
    /// </summary>
    private readonly System.Windows.Threading.DispatcherTimer _clock = new() { Interval = TimeSpan.FromSeconds(20) };
    private DateTime _nextUpdateCheck = DateTime.MaxValue;
    private DateTime _lastPrune;

    public MainViewModel()
    {
        Action<string> setStatus = message => StatusMessage = message;

        IpLists = new IpListsViewModel(_settings, _collector, () => IsBusy, RunBusyAsync, setStatus, SaveSettings, ShowError,
            downloadLists: lists => UpdateListsAsync(lists, []), reapplyFirewall: ReapplyFirewallAsync);
        Firewall = new FirewallViewModel(_settings, IpLists, Progress, setStatus, SaveSettings);
        Domains = new DomainsViewModel(_settings, _collector, IsAdmin, setStatus, SaveSettings, Progress,
            protectionActive: () => ProtectionActive, downloadLists: lists => UpdateListsAsync([], lists));
        Profiles = new ProfilesViewModel(AllLists, IpLists.Sources, onPreviewChanged: RaiseProtectionChanged,
            () => IsBusy || Domains.IsBusy, ApplyPresetAsync, ShowError);
        Monitoring = new MonitoringViewModel(() => IpLists.Database, () => IpLists.Whitelist, () => Firewall.BlockingActive, setStatus, Names);
        Packets = new BlockedPacketsViewModel(() => IpLists.Database, () => Firewall.LoggingEnabled, IsAdmin, Names,
            address => _countries.Find(address));
        Domains.NameResolved += Names.Remember;
        Dashboard = new DashboardViewModel(Packets, Monitoring, IpLists);
        Whitelist = new WhitelistViewModel(_settings, () => IsBusy, OnWhitelistChangedAsync, ShowError);
        Settings = new SettingsViewModel(_settings, IsAdmin, protectionInPlace: () => ProtectionActive || KillSwitch!.Engaged,
            save: () => _settings.Save(AppPaths.SettingsFile), setStatus);
        KillSwitch = new KillSwitchViewModel(_settings, IsAdmin, SaveSettings, setStatus, ShowError);
        Programs = new ProgramsViewModel(_settings, IsAdmin, () => ProtectionActive, SaveSettings, setStatus, ShowError);
        KillSwitch.NoticeRaised += (title, text) => NoticeRaised?.Invoke(title, text);
        KillSwitch.EngagedChanged += Settings.SyncStartupTask; // la tâche de nettoyage doit le retirer au prochain démarrage

        IpLists.Changed += RaiseProtectionChanged;
        Firewall.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(FirewallViewModel.BlockingActive) or nameof(FirewallViewModel.Pending))
                RaiseProtectionChanged();
        };
        Domains.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(DomainsViewModel.BlockingActive) or nameof(DomainsViewModel.Status))
                RaiseProtectionChanged();
        };
        Monitoring.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MonitoringViewModel.SuspiciousCount)) OnPropertyChanged(nameof(TrayStatus));
        };
        Settings.PropertyChanged += async (_, e) =>
        {
            try
            {
                if (SettingsViewModel.PortProperties.Contains(e.PropertyName)) await OnAllowedPortsChangedAsync();
                else if (e.PropertyName == nameof(SettingsViewModel.HistoryDays)) PruneHistory();
                else if (e.PropertyName == nameof(SettingsViewModel.UpdateIntervalHours)) _nextUpdateCheck = DateTime.Now;
            }
            catch (Exception ex)
            {
                ShowError(ex);
            }
        };
        _clock.Tick += async (_, _) =>
        {
            try { await OnClockAsync(); }
            catch (Exception ex) { StatusMessage = "Erreur : " + ex.Message; } // pas de fenêtre d'erreur toutes les 20 s
        };

        ToggleBlockingCommand = new RelayCommand(ToggleProtectionAsync, () => !IsBusy && !Domains.IsBusy, ShowError);
        UpdateListsCommand = new RelayCommand(UpdateAllListsAsync, () => !IsBusy && !Domains.IsBusy, ShowError);
        OpenListManagerCommand = new RelayCommand(() => SelectedTab = ListsTab);
        RestartAsAdminCommand = new RelayCommand(() => RestartAsAdmin(null));
        DisableEverythingCommand = new RelayCommand(DisableEverythingAsync, () => !IsBusy && !Domains.IsBusy, ShowError);
        ApplyChangesCommand = new RelayCommand(ApplyChangesAsync, () => !IsBusy && !Domains.IsBusy, ShowError);
        ExportReportCommand = new RelayCommand(ExportReport, null, ShowError);
        ClearDomainsCommand = new RelayCommand(ClearDomainsCoreAsync,
            () => !IsBusy && !Domains.IsBusy && (Domains.BlockingActive || Domains.Sources.Any(s => s.Enabled)), ShowError);
    }

    /// <summary>Le nom de domaine derrière chaque adresse IP (filtre DNS, cache de Windows, DNS inverse).</summary>
    public DomainNames Names { get; } = new();

    /// <summary>Le pays de chaque adresse, d'après les registres Internet (chargé en arrière-plan au démarrage).</summary>
    private volatile CountryDatabase _countries = CountryDatabase.Empty;

    // ---- Les parties de la fenêtre ----
    public IpListsViewModel IpLists { get; }
    public FirewallViewModel Firewall { get; }
    public DomainsViewModel Domains { get; }
    public ProfilesViewModel Profiles { get; }
    public MonitoringViewModel Monitoring { get; }
    public BlockedPacketsViewModel Packets { get; }
    public DashboardViewModel Dashboard { get; }
    public WhitelistViewModel Whitelist { get; }
    public SettingsViewModel Settings { get; }
    public KillSwitchViewModel KillSwitch { get; }
    public ProgramsViewModel Programs { get; }

    /// <summary>La barre de chargement, en bas de la fenêtre, pour tout ce qui prend du temps.</summary>
    public ProgressViewModel Progress { get; } = new();

    // ---- Commandes ----
    public RelayCommand ToggleBlockingCommand { get; }
    public RelayCommand ExportReportCommand { get; }
    public RelayCommand UpdateListsCommand { get; }
    public RelayCommand OpenListManagerCommand { get; }
    public RelayCommand RestartAsAdminCommand { get; }
    public RelayCommand DisableEverythingCommand { get; }
    public RelayCommand ApplyChangesCommand { get; }

    /// <summary>Onglet Domaines : décoche toutes les listes de domaines et arrête le blocage des domaines (le pare-feu reste).</summary>
    public RelayCommand ClearDomainsCommand { get; }

    // ---- État ----
    public bool IsAdmin { get; } = WindowsFirewallBlocker.IsAdministrator();
    public bool IsNotAdmin => !IsAdmin;

    public bool IsBusy { get => _isBusy; private set => Set(ref _isBusy, value); }

    /// <summary>Rien n'est en cours : le menu de l'icône peut lancer une action.</summary>
    public bool CanAct => !IsBusy && !Domains.IsBusy;

    /// <summary>Un message à montrer en notification près de l'horloge (titre, texte).</summary>
    public event Action<string, string>? NoticeRaised;

    public string StatusMessage { get => _statusMessage; private set => Set(ref _statusMessage, value); }

    public int SelectedTab { get => _selectedTab; set => Set(ref _selectedTab, value); }

    /// <summary>Position de l'onglet « Listes » (Tableau de bord, Alertes, Connexions, Paquets bloqués, Listes…).</summary>
    private const int ListsTab = 4;

    /// <summary>Vrai dès qu'un blocage tourne (IP ou domaines) : le logo tesseract est bleu, rouge sinon.</summary>
    public bool ProtectionActive => Firewall.BlockingActive || Domains.BlockingActive;

    private void RaiseProtectionChanged()
    {
        // La protection vient d'être mise en place ou retirée : la tâche de démarrage suit
        // (elle la retirera au prochain démarrage de Windows).
        if (Settings is not null && ProtectionActive != _protectionWas)
        {
            bool first = _protectionWas is null;
            _protectionWas = ProtectionActive;
            if (!first || ProtectionActive) Settings.SyncStartupTask();
            _ = Programs?.SyncAsync(); // les programmes bloqués suivent la protection
        }
        OnPropertyChanged(nameof(ProtectionActive));
        OnPropertyChanged(nameof(ProtectionText));
        OnPropertyChanged(nameof(ProtectionHeadline));
        OnPropertyChanged(nameof(ProtectionSubtitle));
        OnPropertyChanged(nameof(AlertsEmptyText));
        OnPropertyChanged(nameof(ToggleBlockingLabel));
        OnPropertyChanged(nameof(BlockingStatus));
        OnPropertyChanged(nameof(TrayStatus));
        OnPropertyChanged(nameof(HasPendingChanges));
        OnPropertyChanged(nameof(PendingChangesText));
    }

    /// <summary>
    /// Protection activée, mais des listes ont été cochées ou décochées depuis (par exemple sans les droits
    /// administrateur, ou une écriture ratée) : le bandeau « Appliquer les changements » s'affiche.
    /// </summary>
    public bool HasPendingChanges => ProtectionActive && !Profiles.IsPreviewing && (Firewall.Pending || Domains.HasPendingChanges);

    public string PendingChangesText => (Firewall.Pending, Domains.HasPendingChanges) switch
    {
        (true, true) => "Tu as changé des listes d'IP et coché des listes de domaines : le pare-feu bloque encore l'ancienne sélection et le filtre DNS n'est pas lancé.",
        (true, false) => "Tu as changé des listes d'IP (ou le seuil, la liste blanche, les ports autorisés) : le pare-feu bloque encore l'ancienne sélection.",
        _ => "Tu as coché des listes de domaines : le filtre DNS n'est pas encore lancé (il faut les droits administrateur une fois).",
    };

    /// <summary>Survol du logo : ce qui est vraiment appliqué sur le PC, cases cochées ou non.</summary>
    public string ProtectionText => (Firewall.BlockingActive, Domains.BlockingActive) switch
    {
        (true, true) => $"Protection activée : pare-feu ({Firewall.RuleCount} règles) et {Domains.BlockedDomainCount:N0} domaines (filtre DNS)",
        (true, false) => $"Protection activée : pare-feu ({Firewall.RuleCount} règles)",
        (false, true) => $"Protection activée : {Domains.BlockedDomainCount:N0} domaines bloqués par le filtre DNS (pare-feu inactif)",
        _ => "Protection désactivée",
    };

    /// <summary>Le titre de la grande carte du tableau de bord.</summary>
    public string ProtectionHeadline => ProtectionActive ? "Protection active" : "Protection désactivée";

    public string ProtectionSubtitle => ProtectionActive
        ? "Le filtrage des connexions est en cours." +
          (Firewall.BlockingActive && !Firewall.AllowedPorts.IsEmpty ? $" Ports laissés passer : {Firewall.AllowedPorts.Describe()}." : "")
        : "Rien n'est bloqué : choisis tes listes, puis active la protection.";

    /// <summary>
    /// Onglet Alertes vide. Protection activée, c'est le résultat attendu : le pare-feu arrête les connexions vers les
    /// adresses listées avant qu'elles s'ouvrent, donc aucune n'apparaît dans les connexions TCP.
    /// </summary>
    public string AlertsEmptyText => Firewall.BlockingActive
        ? "Aucune alerte : aucune connexion vers une adresse de tes listes n'a réussi à s'ouvrir.\nC'est le signe que la protection marche. Ce que le pare-feu a arrêté est dans « Paquets bloqués »."
        : "Aucune alerte pour l'instant.\nLe pare-feu ne bloque pas : si un programme joint une adresse de tes listes, il apparaîtra ici (ce qui aurait été bloqué).";

    /// <summary>« v0.1 » : la version du logiciel (balise Version du projet).</summary>
    public string AppVersion { get; } = "v" + (typeof(MainViewModel).Assembly.GetName().Version?.ToString(2) ?? "1.0");

    /// <summary>Texte de survol de l'icône de la barre des tâches.</summary>
    public string TrayStatus =>
        (ProtectionActive ? "NewGenPeerBlock : protection activée" : "NewGenPeerBlock : protection désactivée")
        + (Monitoring.SuspiciousCount > 0 ? $" · {Monitoring.SuspiciousCount} suspecte(s)" : "");

    /// <summary>L'interrupteur unique : pare-feu (IP) et filtre DNS (domaines) ensemble.</summary>
    public string ToggleBlockingLabel => ProtectionActive ? "Désactiver la protection" : "Activer la protection";

    public string BlockingStatus => ProtectionActive
        ? $"Protection activée : {Firewall.BlockedAddresses:N0} IPv4{V6Text(Firewall.BlockedRanges6)} · {Domains.BlockedDomainCount:N0} domaines"
        : $"Protection désactivée : {IpLists.BlockableAddresses:N0} IPv4{V6Text(IpLists.BlockableRanges6)} et {Domains.BlockableCount:N0} domaines bloqués à l'activation";

    private static string V6Text(int ranges) => ranges > 0 ? $" + {ranges:N0} réseaux IPv6" : "";

    // ---- Démarrage ----

    public async Task InitializeAsync()
    {
        // 1. Charge le cache disque et les listes intégrées activées (démarrage rapide, même hors ligne).
        await IpLists.InitializeAsync();

        // 2. Des règles existent déjà ? Le blocage est resté actif depuis la dernière fois.
        try
        {
            await Firewall.InitializeAsync();
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }

        // Le coupe-circuit VPN posé plus tôt dans la session (il ne dépend pas des listes).
        try
        {
            await KillSwitch.InitializeAsync();
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }

        // Des programmes à bloquer maintenant, ou des règles restées d'avant à retirer.
        await Programs.SyncAsync();

        // 3. Lance la surveillance.
        await Monitoring.StartAsync();
        Packets.Start();
        StatusMessage = IsAdmin
            ? "Prêt. Surveillance des connexions active."
            : "Prêt. Surveillance active. Relance en administrateur pour pouvoir bloquer.";

        // 4. Charge les listes de domaines, puis met à jour les listes trop vieilles (IP et domaines ensemble, avec la barre),
        //    sauf si l'option « Mettre à jour au démarrage » est décochée. Les listes jamais téléchargées, elles, le sont.
        await Domains.InitializeAsync();
        RaiseProtectionChanged();
        PruneHistory();
        try
        {
            if (_settings.UpdateAtStartup)
                await UpdateListsAsync(IpLists.StaleSources(), Domains.StaleSources());
            else
                await UpdateListsAsync(IpLists.MissingSources(), Domains.MissingSources());
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }
        _nextUpdateCheck = DateTime.Now + UpdateCheckInterval;
        _clock.Start();

        // Les listes officielles d'Amazon, Google… (une fois par semaine) pour repérer les listes périmées.
        await IpLists.CheckStaleListsAsync(download: true);

        // Le pays des adresses (carte du tableau de bord), sans bloquer le reste.
        _ = LoadCountriesAsync();

        // Un blocage resté en place alors que plus rien n'est coché (changement enregistré sans être appliqué,
        // par exemple sans les droits administrateur) : on le dit, sinon le logo bleu ne s'explique pas.
        if (Firewall.BlockingActive && !IpLists.Sources.Any(s => s.Enabled))
            StatusMessage = $"Attention : {Firewall.RuleCount} règles de pare-feu bloquent encore alors qu'aucune liste d'IP n'est cochée. " +
                            "« Désactiver la protection » pour les retirer.";

        // 5. Relancé en administrateur pour finir une action : on termine le travail, sans rien redemander.
        var args = Environment.GetCommandLineArgs();
        if (!IsAdmin) return;
        try
        {
            if (args.Contains(ClearDomainsArg))
                await ClearDomainsCoreAsync();
            else if (args.Contains(DisableAllArg))
            {
                await DisableProtectionCoreAsync(uncheckAll: true);
                await KillSwitch.DisengageAsync(ask: false);
            }
            else if (args.Contains(DisableProtectionArg))
                await DisableProtectionCoreAsync(uncheckAll: false);
            else if (args.Contains(ApplyChangesArg))
                await ActivateCheckedListsAsync(null, "Application des changements");
            else if (args.Contains(ActivateProfileArg))
                await ActivateCheckedListsAsync(Profiles.CurrentPreset()?.Name);
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }
    }

    // ---- Mise à jour des listes ----

    /// <summary>Bouton "Mettre à jour" et menu de l'icône : toutes les listes cochées, IP et domaines.</summary>
    private Task UpdateAllListsAsync() => UpdateListsAsync(
        IpLists.EnabledSources(),
        Domains.Sources.Where(s => s.Enabled && !s.Source.IsLocalFile).ToList());

    /// <summary>
    /// Télécharge des listes avec la barre de chargement puis, si la protection est activée,
    /// met tout de suite le pare-feu et le filtre DNS à jour.
    /// </summary>
    private async Task UpdateListsAsync(IReadOnlyList<SourceViewModel> ipLists, IReadOnlyList<SourceViewModel> domainLists)
    {
        if (ipLists.Count + domainLists.Count == 0) return;
        bool reapply = ProtectionActive && IsAdmin;
        int failed = 0;
        await Progress.RunAsync("Mise à jour des listes", () => RunBusyAsync(async () =>
        {
            Progress.Phase(0, reapply ? 60 : 100);
            failed = await DownloadListsAsync(ipLists, domainLists);
            if (!reapply) return;
            Progress.Phase(60, 85);
            await Firewall.ApplyAsync();
            Progress.Phase(85, 100);
            await Domains.ApplyAsync();
        }), () => failed == 0
            ? ("Listes à jour." + (reapply ? " " + ProtectionSummary() : ""), false)
            : ($"{failed} liste(s) en échec : l'ancienne version est gardée (détail dans la colonne « État »).", true));

        StatusMessage = failed == 0
            ? "Listes à jour."
            : $"{failed} liste(s) en échec : l'ancienne version est gardée (détail dans la colonne « État »).";
    }

    /// <summary>
    /// Télécharge en parallèle (le temps total est celui de la liste la plus lente) et fait avancer
    /// la barre liste par liste. Renvoie le nombre d'échecs.
    /// </summary>
    private async Task<int> DownloadListsAsync(IReadOnlyList<SourceViewModel> ipLists, IReadOnlyList<SourceViewModel> domainLists)
    {
        int total = ipLists.Count + domainLists.Count, done = 0;
        if (total > 0)
        {
            Progress.Step(0, $"Téléchargement des listes : 0 / {total}…");
            async Task One(SourceViewModel vm, Func<SourceViewModel, Task> download)
            {
                await download(vm);
                done++;
                Progress.Step((double)done / total, $"Téléchargement des listes : {done} / {total}  ·  {vm.Name}");
            }
            await Task.WhenAll(ipLists.Select(vm => One(vm, IpLists.UpdateOneAsync))
                .Concat(domainLists.Select(vm => One(vm, Domains.UpdateOneAsync))));
        }
        IpLists.RebuildDatabase();
        Domains.Recount();
        return ipLists.Concat(domainLists).Count(s => s.HasError);
    }

    // ---- Pays des adresses ----

    /// <summary>
    /// Charge les fichiers des registres Internet déjà en cache, puis télécharge ceux qui manquent ou ont plus d'un mois
    /// (environ 45 Mo pour les cinq). Un échec garde l'ancienne version : la carte reste juste moins à jour.
    /// </summary>
    private async Task LoadCountriesAsync()
    {
        try
        {
            _countries = await Task.Run(() => CountryDatabase.LoadCache(AppPaths.CacheDirectory));
            var outdated = CountryDatabase.Outdated(AppPaths.CacheDirectory, DateTime.Now).ToList();
            if (outdated.Count == 0) return;
            using var http = new System.Net.Http.HttpClient { Timeout = TimeSpan.FromMinutes(5) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("NewGenPeerBlock");
            int failed = 0;
            await Task.WhenAll(outdated.Select(async s =>
            {
                try { await CountryDatabase.DownloadAsync(http, AppPaths.CacheDirectory, s.Registry, s.Url); }
                catch (Exception ex) when (ex is System.Net.Http.HttpRequestException or IOException or TaskCanceledException) { Interlocked.Increment(ref failed); }
            }));
            _countries = await Task.Run(() => CountryDatabase.LoadCache(AppPaths.CacheDirectory));
            if (failed > 0) StatusMessage = $"Pays des adresses : {failed} registre(s) Internet injoignable(s), la carte sera complétée plus tard.";
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            StatusMessage = "Pays des adresses indisponibles : " + ex.Message;
        }
    }

    // ---- Minuterie : web temporaire, mises à jour, historique ----

    /// <summary>Les listes trop vieilles sont cherchées toutes les 10 minutes pendant que l'appli tourne.</summary>
    private static readonly TimeSpan UpdateCheckInterval = TimeSpan.FromMinutes(10);

    private async Task OnClockAsync()
    {
        // Une plage horaire commence ou finit : les règles des programmes suivent.
        await Programs.SyncAsync();

        // « Autoriser le web 15 min » est fini : le pare-feu rebloque le web.
        if (_settings.AllowWebUntil is DateTime until && until <= DateTime.Now)
        {
            Settings.WebUntil = null; // déclenche la réécriture du pare-feu (OnAllowedPortsChangedAsync)
            if (!_settings.AllowWeb) NoticeRaised?.Invoke("Web de nouveau bloqué", "Les 15 ou 60 minutes sont passées : le web vers les adresses des listes est de nouveau bloqué.");
        }

        if (_lastPrune.Date != DateTime.Today) PruneHistory();

        if (_settings.UpdateIntervalHours > 0 && DateTime.Now >= _nextUpdateCheck && CanAct)
        {
            _nextUpdateCheck = DateTime.Now + UpdateCheckInterval;
            await UpdateListsAsync(IpLists.StaleSources(), Domains.StaleSources());
        }
    }

    /// <summary>Efface de detections.csv ce qui dépasse la durée choisie dans les paramètres.</summary>
    private void PruneHistory()
    {
        _lastPrune = DateTime.Now;
        if (_settings.HistoryDays <= 0) return;
        int removed = DetectionLog.Prune(AppPaths.DetectionLogFile, DateTime.Now.AddDays(-_settings.HistoryDays));
        if (removed > 0) StatusMessage = $"Historique : {removed} détection(s) de plus de {_settings.HistoryDays} jours effacée(s).";
    }

    // ---- Ports autorisés (comme « Allow HTTP » de PeerBlock) ----

    /// <summary>Menu de l'icône : « Autoriser le web » (permanent), coché ou décoché.</summary>
    public void ToggleAllowWeb() => Settings.AllowWeb = !Settings.AllowWeb;

    /// <summary>Menu de l'icône : le web autorisé pendant <paramref name="minutes"/> minutes ; 0 annule.</summary>
    public void AllowWebFor(int minutes) => Settings.WebUntil = minutes > 0 ? DateTime.Now.AddMinutes(minutes) : null;

    /// <summary>
    /// Une case de ports a changé : si le pare-feu bloque, ses règles sont réécrites tout de suite (en administrateur) ;
    /// sinon le bandeau « Appliquer les changements » s'affiche. Protection désactivée : servira à la prochaine activation.
    /// </summary>
    private async Task OnAllowedPortsChangedAsync()
    {
        Firewall.RefreshPending();
        RaiseProtectionChanged();
        if (!Firewall.BlockingActive || !Firewall.Pending) return; // rien d'écrit, ou déjà en accord (même ports)
        if (!IsAdmin)
        {
            StatusMessage = "Ports autorisés enregistrés : « Appliquer les changements » pour réécrire le pare-feu (droits administrateur).";
            return;
        }
        if (!CanAct)
        {
            StatusMessage = "Ports autorisés enregistrés : « Appliquer les changements » une fois l'opération en cours finie.";
            return;
        }
        await Progress.RunAsync("Ports autorisés : mise à jour du pare-feu", () => RunBusyAsync(Firewall.ApplyAsync), () => (ProtectionSummary(), false));
        var ports = Firewall.AllowedPorts;
        StatusMessage = ports.IsEmpty
            ? "Pare-feu réécrit : plus aucun port autorisé, tout est bloqué vers les adresses des listes."
            : $"Pare-feu réécrit : {ports.Describe()} laissés passer, le reste est bloqué.";
    }

    // ---- Profils ----

    private List<SourceViewModel> AllLists() => [.. IpLists.Sources, .. Domains.Sources];

    /// <summary>Argument de relance : une fois administrateur, activer le profil sans rien redemander.</summary>
    private const string ActivateProfileArg = "--activer-profil";

    /// <summary>
    /// Une seule confirmation (OK), puis tout s'enchaîne sans autre question : les listes du profil sont
    /// cochées, chargées, et le blocage est activé (pare-feu pour les IP, filtre DNS pour les domaines).
    /// </summary>
    private async Task ApplyPresetAsync(ListPreset preset)
    {
        var all = AllLists();
        int total = all.Count(vm => preset.Includes(vm.Source));

        string action = preset.Lists.Count == 0
            ? "Le blocage sera désactivé (pare-feu et filtre DNS)."
            : "Le blocage sera activé tout de suite : pare-feu Windows pour les adresses IP, filtre DNS pour les noms de domaine.";
        if (!IsAdmin)
            action += "\nIl faut les droits administrateur : NewGenPeerBlock va redémarrer en administrateur et s'en charger tout seul.";

        var answer = MessageBox.Show(
            $"{preset.Description}\n\n{total} liste(s). {action}" +
            (preset.Warning is null ? "" : $"\n\n⚠ {preset.Warning}") +
            (preset.Lists.Count == 0 ? "" : "\n\nEnsuite, redémarre ton navigateur pour qu'il oublie les sites déjà ouverts."),
            $"Profil « {preset.Name} »", MessageBoxButton.OKCancel,
            preset.Warning is null ? MessageBoxImage.Information : MessageBoxImage.Warning);
        if (answer != MessageBoxResult.OK) return;

        foreach (var vm in all) vm.SetEnabledQuietly(preset.Includes(vm.Source));
        IpLists.ResetThreshold();
        SaveSettings(); // le profil est gardé, même si on redémarre en administrateur

        if (!IsAdmin)
        {
            RestartAsAdmin(ActivateProfileArg);
            return;
        }
        await ActivateCheckedListsAsync(preset.Name);
    }

    /// <summary>
    /// Charge les listes cochées qui ne le sont pas encore, puis met le pare-feu et le filtre DNS
    /// en accord avec elles, sans confirmation (déjà donnée). Aucune liste : la protection est retirée.
    /// Tout se suit dans la barre de chargement : téléchargement, pare-feu, filtre DNS.
    /// </summary>
    private async Task ActivateCheckedListsAsync(string? profileName, string? title = null)
    {
        title ??= profileName is null ? "Activation de la protection" : $"Application du profil « {profileName} »";
        string? dnsError = null;
        await Progress.RunAsync(title, () => RunBusyAsync(async () =>
        {
            Progress.Phase(0, 40);
            await DownloadListsAsync(IpLists.MissingSources(), Domains.MissingSources());

            Progress.Phase(40, 75);
            await Firewall.ApplyAsync(); // aucune adresse : retire les règles

            Progress.Phase(75, 100);
            try { await Domains.ApplyAsync(); }
            // le pare-feu, lui, est en place
            catch (Exception ex) when (ex is IOException or InvalidOperationException or System.Net.Sockets.SocketException) { dnsError = ex.Message; }
        }), () => (ProtectionSummary(), dnsError is not null));

        StatusMessage = ProtectionSummary() +
                        (ProtectionActive ? " Redémarre ton navigateur pour qu'il oublie les sites déjà ouverts." : "");
        if (dnsError is not null)
            MessageBox.Show("Le filtre DNS n'a pas pu démarrer : " + dnsError + "\n\nLe blocage par adresse IP (pare-feu) est bien en place.",
                "Filtre DNS", MessageBoxButton.OK, MessageBoxImage.Warning);
    }

    /// <summary>Ce qui est bloqué en ce moment, en une phrase.</summary>
    private string ProtectionSummary() => ProtectionActive
        ? $"Protection activée : {Firewall.BlockedAddresses:N0} adresses IPv4" +
          (Firewall.BlockedRanges6 > 0 ? $" + {Firewall.BlockedRanges6:N0} réseaux IPv6" : "") +
          $" et {Domains.BlockedDomainCount:N0} domaines bloqués."
        : "Protection désactivée : rien n'est bloqué.";

    // ---- Interrupteur de protection ----

    /// <summary>Argument de relance : une fois administrateur, retirer le blocage sans rien redemander.</summary>
    private const string DisableProtectionArg = "--desactiver-protection";

    /// <summary>Argument de relance : une fois administrateur, tout désactiver sans rien redemander.</summary>
    private const string DisableAllArg = "--tout-desactiver";

    /// <summary>
    /// Le bouton principal. Il agit sur tout à la fois : pare-feu (adresses IP) et filtre DNS (domaines).
    /// Désactiver garde les listes cochées : un clic sur « Activer » remet la même protection.
    /// </summary>
    private Task ToggleProtectionAsync() => ProtectionActive ? DisableProtectionAsync() : EnableProtectionAsync();

    private async Task EnableProtectionAsync()
    {
        int ipLists = IpLists.Sources.Count(s => s.Enabled), domainLists = Domains.Sources.Count(s => s.Enabled);
        if (ipLists + domainLists == 0)
        {
            MessageBox.Show("Aucune liste cochée : choisis d'abord un profil dans l'onglet Listes, " +
                            "par exemple « Sécurité (recommandé) ».",
                "Activer la protection", MessageBoxButton.OK, MessageBoxImage.Information);
            SelectedTab = ListsTab;
            return;
        }

        string status = StatusMessage;
        StatusMessage = "Vérification des listes périmées…";
        var stale = await IpLists.CheckStaleListsAsync(download: true);
        StatusMessage = status;
        var preview = IpLists.BuildBlocklist();
        bool needsDownload = IpLists.MissingSources().Count > 0 || Domains.MissingSources().Count > 0;
        var answer = MessageBox.Show(
            "Activer la protection ?\n\n" +
            $"• Pare-feu Windows : {preview.V4.AddressCount:N0} adresses IPv4" +
            (preview.V6.Count > 0 ? $" + {preview.V6.Count:N0} réseaux IPv6" : "") + $" ({ipLists} liste(s) d'IP)\n" +
            $"• Filtre DNS : {Domains.BlockableCount:N0} domaines ({domainLists} liste(s) de domaines)\n" +
            (needsDownload ? "• Les listes pas encore chargées le seront d'abord (depuis le disque quand elles sont livrées avec le logiciel).\n" : "") + "\n" +
            FirewallViewModel.SafeguardText(preview) +
            StaleText(stale) +
            "Le pare-feu bloque même quand l'application est fermée ; le filtre DNS, lui, tourne avec l'application " +
            "(fermée, ton DNS habituel prend le relais : internet marche toujours).\n" +
            "Au prochain redémarrage du PC, tout est retiré : c'est toi qui réactives la protection." +
            (IsAdmin ? "" : "\n\nIl faut les droits administrateur : NewGenPeerBlock va redémarrer en administrateur et s'en charger tout seul."),
            "Activer la protection", MessageBoxButton.OKCancel, MessageBoxImage.Warning);
        if (answer != MessageBoxResult.OK) return;

        if (!IsAdmin)
        {
            RestartAsAdmin(ActivateProfileArg);
            return;
        }
        await ActivateCheckedListsAsync(null);
    }

    /// <summary>Le paragraphe « listes périmées » de la confirmation (vide s'il n'y a rien à signaler).</summary>
    private static string StaleText(IReadOnlyList<StaleOverlap> stale) => stale.Count == 0 ? "" :
        "⚠ Listes périmées (faux positifs probables) :\n" +
        string.Concat(stale.Take(4).Select(s => $"• {s.Text}\n")) +
        (stale.Count > 4 ? $"• … et {stale.Count - 4} autre(s) : voir le tableau de bord.\n" : "") +
        "Ces listes ne sont plus mises à jour. Décoche-les, ou autorise les adresses touchées (clic droit dans « Paquets bloqués »).\n\n";

    private async Task DisableProtectionAsync()
    {
        if (!IsAdmin)
        {
            if (MessageBox.Show("Retirer le blocage demande les droits administrateur : NewGenPeerBlock va redémarrer " +
                                "en administrateur et s'en charger tout seul.",
                    "Désactiver la protection", MessageBoxButton.OKCancel, MessageBoxImage.Information) == MessageBoxResult.OK)
                RestartAsAdmin(DisableProtectionArg);
            return;
        }
        await DisableProtectionCoreAsync(uncheckAll: false);
    }

    /// <summary>
    /// Retire le blocage (règles du pare-feu, puis filtre DNS) avec la barre de chargement.
    /// <paramref name="uncheckAll"/> : « Tout désactiver », les listes sont aussi décochées.
    /// </summary>
    private async Task DisableProtectionCoreAsync(bool uncheckAll)
    {
        if (uncheckAll) UncheckAllLists();
        int rules = 0, domains = 0;
        await Progress.RunAsync(uncheckAll ? "Tout désactiver" : "Désactivation de la protection", () => RunBusyAsync(async () =>
        {
            if (!IsAdmin) return;
            Progress.Phase(0, 40);
            rules = await Firewall.RemoveAllAsync();
            Progress.Phase(40, 100);
            if (Domains.BlockingActive) domains = await Domains.DeactivateAsync();
        }), () => (DisabledSummary(rules, domains, uncheckAll), false));

        StatusMessage = DisabledSummary(rules, domains, uncheckAll) + " Redémarre ton navigateur pour qu'il retrouve tous les sites.";
    }

    private static string DisabledSummary(int rules, int domains, bool listsUnchecked) =>
        $"Protection désactivée : {rules} règle(s) supprimée(s) du pare-feu, filtre DNS arrêté ({domains:N0} domaines) et DNS de Windows remis comme avant."
        + (listsUnchecked ? " Toutes les listes sont décochées." : " Tes listes restent cochées : « Activer la protection » les remet en un clic.");

    /// <summary>Protection activée : le pare-feu suit tout de suite les listes cochées, le seuil et la liste blanche.</summary>
    private async Task ReapplyFirewallAsync()
    {
        if (!ProtectionActive || !IsAdmin) return;
        await Progress.RunAsync("Mise à jour du pare-feu", () => RunBusyAsync(Firewall.ApplyAsync), () => (ProtectionSummary(), false));
    }

    private async Task OnWhitelistChangedAsync()
    {
        SaveSettings();
        IpLists.RebuildDatabase(); // recalcule aussi la liste blanche
        Monitoring.Refresh();
        await ReapplyFirewallAsync();
    }

    // ---- Changements en attente ----

    /// <summary>Argument de relance : une fois administrateur, appliquer les cases cochées sans rien redemander.</summary>
    private const string ApplyChangesArg = "--appliquer-changements";

    /// <summary>
    /// Bandeau « Appliquer les changements » : met le pare-feu et le filtre DNS en accord avec les cases cochées.
    /// Pas de confirmation en plus : la demande d'administrateur de Windows suffit.
    /// </summary>
    private async Task ApplyChangesAsync()
    {
        if (!IsAdmin)
        {
            RestartAsAdmin(ApplyChangesArg);
            return;
        }
        await ActivateCheckedListsAsync(null, "Application des changements");
    }

    // ---- Tout désactiver ----

    /// <summary>
    /// Une confirmation, puis : toutes les listes décochées, les règles du pare-feu supprimées et
    /// le DNS de Windows remis comme avant. Le PC se retrouve comme si NewGenPeerBlock n'avait rien bloqué.
    /// </summary>
    private async Task DisableEverythingAsync()
    {
        bool restart = ProtectionActive && !IsAdmin;
        var answer = MessageBox.Show(
            "Tout désactiver ?\n\n" +
            $"• {Firewall.RuleCount} règle(s) supprimée(s) du pare-feu Windows\n" +
            $"• filtre DNS arrêté ({Domains.BlockedDomainCount:N0} domaines) et DNS de Windows remis comme avant\n" +
            "• toutes les listes d'IP et de domaines décochées\n" +
            (KillSwitch.Engaged ? "• coupe-circuit VPN retiré\n" : "") + "\n" +
            "Les listes déjà téléchargées restent sur le disque, prêtes pour plus tard." +
            (restart ? "\n\nIl faut les droits administrateur : NewGenPeerBlock va redémarrer en administrateur et s'en charger tout seul." : ""),
            "Tout désactiver", MessageBoxButton.OKCancel, MessageBoxImage.Warning);
        if (answer != MessageBoxResult.OK) return;

        if (restart)
        {
            UncheckAllLists();
            RestartAsAdmin(DisableAllArg);
            return;
        }
        await DisableProtectionCoreAsync(uncheckAll: true);
        await KillSwitch.DisengageAsync(ask: false);
    }

    private void UncheckAllLists()
    {
        IpLists.UncheckAll();
        foreach (var vm in Domains.Sources) vm.SetEnabledQuietly(false);
        SaveSettings();
        IpLists.RebuildDatabase();
        Domains.Recount();
    }

    // ---- Désactiver tous les domaines ----

    /// <summary>Argument de relance (anciennes versions) : une fois administrateur, arrêter le filtre DNS.</summary>
    private const string ClearDomainsArg = "--vider-hosts";

    /// <summary>
    /// Toutes les listes de domaines décochées : le filtre ne bloque plus aucun domaine, tout de suite et sans droits
    /// administrateur. En administrateur, il est aussi arrêté et le DNS d'origine de Windows remis.
    /// Le pare-feu et les listes d'IP ne bougent pas. Pas de confirmation : recocher une liste suffit pour revenir.
    /// </summary>
    private async Task ClearDomainsCoreAsync()
    {
        int blocked = Domains.BlockedDomainCount;
        Domains.UncheckAll(); // le filtre, s'il tourne, n'a plus rien à bloquer
        if (Domains.BlockingActive && IsAdmin)
            await Progress.RunAsync("Désactivation des domaines", () => RunBusyAsync(async () =>
            {
                await Domains.DeactivateAsync();
            }), () => (DomainsClearedText(blocked), false));
        else
            await Task.Run(HostsFileBlocker.FlushDnsCache);
        StatusMessage = DomainsClearedText(blocked);
        RaiseProtectionChanged();
    }

    private string DomainsClearedText(int blocked) =>
        (blocked > 0
            ? $"Listes de domaines décochées : les {blocked:N0} domaines ne sont plus bloqués."
            : "Listes de domaines décochées : aucun domaine n'est bloqué.")
        + (Firewall.BlockingActive ? " Le pare-feu (adresses IP) reste actif." : "");

    // ---- Rapport ----

    /// <summary>
    /// « Exporter un rapport » : une page HTML autonome (chiffres, graphique par jour, carte, classements, alertes),
    /// enregistrée où l'utilisateur veut puis ouverte dans le navigateur, d'où il peut l'imprimer en PDF.
    /// </summary>
    private void ExportReport()
    {
        var now = DateTime.Now;
        var dialog = new Microsoft.Win32.SaveFileDialog
        {
            Title = "Exporter le rapport",
            FileName = HtmlReport.FileName(now),
            DefaultExt = ".html",
            Filter = "Page web (*.html)|*.html",
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
        };
        if (dialog.ShowDialog() != true) return;

        var input = new ReportInput
        {
            Now = now,
            Stats = Packets.Stats,
            Detections = Monitoring.Detections.ToList(),
            ProtectionActive = ProtectionActive,
            ActiveLists = IpLists.EnabledSources().Select(s => s.Name).ToList(),
            BlockedAddresses = Firewall.BlockedAddresses,
            BlockedDomains = Domains.BlockedDomainCount,
            AllowedPorts = Firewall.BlockingActive && !Firewall.AllowedPorts.IsEmpty ? Firewall.AllowedPorts.Describe() : "",
            Version = AppVersion,
            CountryName = WorldMap.NameOf,
            Map = WorldMap.ReportShapes(),
        };
        File.WriteAllText(dialog.FileName, HtmlReport.Build(input), new System.Text.UTF8Encoding(false));
        StatusMessage = $"Rapport enregistré : {dialog.FileName}";
        Process.Start(new ProcessStartInfo(dialog.FileName) { UseShellExecute = true });
    }

    // ---- Divers ----

    private void RestartAsAdmin(string? arguments)
    {
        try
        {
            Process.Start(new ProcessStartInfo(Environment.ProcessPath!)
            {
                UseShellExecute = true,
                Verb = "runas",
                Arguments = arguments ?? "",
            });
            App.Quit();
        }
        catch (Win32Exception)
        {
            StatusMessage = "Élévation annulée.";
        }
    }

    private async Task RunBusyAsync(Func<Task> action)
    {
        if (IsBusy) { await action(); return; } // déjà dans une opération (appel imbriqué)
        IsBusy = true;
        try { await action(); }
        finally { IsBusy = false; }
    }

    private void SaveSettings()
    {
        Profiles?.EndPreview(); // une case changée à la main pendant l'aperçu : les cases affichées deviennent le réglage
        Profiles?.UpdateCurrentPreset();
        foreach (var s in AllLists()) _settings.EnabledSources[s.Source.Id] = s.Enabled;
        _settings.Save(AppPaths.SettingsFile);
    }

    private void ShowError(Exception ex)
    {
        StatusMessage = "Erreur : " + ex.Message;
        MessageBox.Show(ex.Message, "NewGenPeerBlock", MessageBoxButton.OK, MessageBoxImage.Error);
    }

    public void Dispose()
    {
        _clock.Stop();
        Monitoring.Stop();
        Packets.Stop();
        _collector.Dispose();
    }
}
