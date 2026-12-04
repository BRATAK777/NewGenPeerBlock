using System.Collections.ObjectModel;
using System.IO;
using System.Net.Http;
using System.Windows;
using NewGenPeerBlock.Core.Dns;
using NewGenPeerBlock.Core.Lists;
using NewGenPeerBlock.Core.Settings;

namespace NewGenPeerBlock.App.ViewModels;

/// <summary>
/// Onglet "Domaines" : blocage par nom de domaine avec le filtre DNS intégré.
/// Complète le pare-feu (qui bloque des IP) : un site de phishing change souvent
/// d'adresse IP, mais son nom de domaine reste le même.
///
/// Le filtre (<see cref="DnsFilterServer"/>) est un petit serveur DNS sur ce PC : Windows lui envoie ses
/// requêtes, il répond « introuvable » pour les domaines listés et transmet le reste au vrai serveur DNS.
/// Contrairement au fichier hosts, aucune limite de taille, et cocher ou décocher une liste agit tout de suite,
/// sans droits administrateur (il n'en faut que pour rediriger le DNS de Windows, à l'activation).
///
/// Pas d'interrupteur ici : le filtre suit l'interrupteur unique « Activer la protection » du tableau de bord et de l'onglet Alertes.
/// </summary>
public sealed class DomainsViewModel : ObservableObject
{
    private const int RecentBlockedMax = 200;

    private readonly AppSettings _settings;
    private readonly BlocklistCollector _collector;
    private readonly DnsFilterServer _filter = new();
    private readonly WindowsDnsRedirect _redirect = new(AppPaths.DnsBackupFile);
    private readonly HostsFileBlocker _hosts = new(backupPath: AppPaths.HostsBackupFile); // ancien blocage, à retirer
    private readonly Dictionary<string, DomainSnapshot> _snapshots = [];
    private readonly Action<string> _setStatus;
    private readonly Action _saveSettings;
    private readonly ProgressViewModel _progress;
    private readonly Func<bool> _protectionActive;
    private readonly Func<IReadOnlyList<SourceViewModel>, Task> _downloadLists;
    private readonly System.Windows.Threading.DispatcherTimer _statsTimer = new() { Interval = TimeSpan.FromSeconds(1) };

    private bool _blockingActive;
    private bool _isBusy;
    private int _blockableCount;
    private int _legacyHostsCount;
    private long _shownQueries = -1;
    private string _checkInput = "";
    private string _checkResult = "";
    private string _newException = "";
    private string? _selectedException;

    /// <summary>Le filtre a transmis une réponse avec des adresses : (nom, adresses). Peut arriver depuis n'importe quel thread.</summary>
    public event Action<string, IReadOnlyList<System.Net.IPAddress>>? NameResolved;

    public DomainsViewModel(AppSettings settings, BlocklistCollector collector, bool isAdmin,
                            Action<string> setStatus, Action saveSettings, ProgressViewModel progress,
                            Func<bool> protectionActive, Func<IReadOnlyList<SourceViewModel>, Task> downloadLists)
    {
        _progress = progress;
        _protectionActive = protectionActive;
        _downloadLists = downloadLists;
        _settings = settings;
        _collector = collector;
        _setStatus = setStatus;
        _saveSettings = saveSettings;
        IsAdmin = isAdmin;

        foreach (var source in DefaultDomainSources.Create())
        {
            source.Enabled = settings.EnabledSources.TryGetValue(source.Id, out bool on) ? on : source.EnabledByDefault;
            Sources.Add(new SourceViewModel(source, OnSourceToggled));
        }
        // Listes de domaines livrées avec le logiciel (ex. HOSTS de Bluetack), désactivées par défaut.
        foreach (var source in BundledLists.Discover(BundledLists.DefaultFolder).Where(s => s.Kind == ListKind.Domains))
        {
            source.Enabled = settings.EnabledSources.TryGetValue(source.Id, out bool on) && on;
            Sources.Add(new SourceViewModel(source, OnSourceToggled));
        }
        foreach (var entry in settings.DomainWhitelist) Exceptions.Add(entry);

        CheckCommand = new RelayCommand(Check);
        AddExceptionCommand = new RelayCommand(AddExceptionAsync, () => !IsBusy, ShowError);
        RemoveExceptionCommand = new RelayCommand(RemoveExceptionAsync, () => !IsBusy && SelectedException is not null, ShowError);

        // Chaque domaine bloqué s'affiche en direct (le filtre l'annonce depuis son propre thread).
        var dispatcher = System.Windows.Application.Current?.Dispatcher;
        _filter.Answered += (name, addresses) => NameResolved?.Invoke(name, addresses);
        _filter.DomainBlocked += name => dispatcher?.BeginInvoke(() =>
        {
            RecentBlocked.Insert(0, new BlockedDomain(DateTime.Now, name));
            if (RecentBlocked.Count > RecentBlockedMax) RecentBlocked.RemoveAt(RecentBlocked.Count - 1);
        });
        _statsTimer.Tick += (_, _) =>
        {
            if (_filter.Queries == _shownQueries) return;
            _shownQueries = _filter.Queries;
            OnPropertyChanged(nameof(CountText));
            OnPropertyChanged(nameof(EncryptedStatus));
        };
    }

    // ---- DNS chiffré ----

    /// <summary>Les choix de la liste « Envoyer les questions en DNS chiffré ».</summary>
    public IReadOnlyList<TextChoice> EncryptedChoices { get; } =
        [new("", "Non : en clair, au DNS habituel (celui de ta box)"),
         .. EncryptedDns.Providers.Where(p => p.CanUpstream).Select(p => new TextChoice(p.Id, p.Name))];

    public string EncryptedProvider
    {
        get => _settings.EncryptedDnsProvider;
        set
        {
            value ??= "";
            if (_settings.EncryptedDnsProvider == value) return;
            _settings.EncryptedDnsProvider = value;
            _saveSettings();
            _filter.EncryptedUpstream = EncryptedDns.Find(value); // effet immédiat si le filtre tourne
            OnPropertyChanged();
            OnPropertyChanged(nameof(EncryptedStatus));
        }
    }

    public bool BlockFirefoxDoh
    {
        get => _settings.BlockFirefoxDoh;
        set
        {
            if (_settings.BlockFirefoxDoh == value) return;
            _settings.BlockFirefoxDoh = value;
            _saveSettings();
            _filter.BlockFirefoxDoh = value;
            OnPropertyChanged();
        }
    }

    /// <summary>« 1 234 questions envoyées chiffrées · 2 repassées en clair (service injoignable) ».</summary>
    public string EncryptedStatus =>
        !BlockingActive ? "Le filtre DNS démarre avec la protection : rien n'est envoyé pour l'instant."
        : _filter.EncryptedUpstream is null ? "Les questions partent en clair vers ton DNS habituel : ton fournisseur d'accès peut voir les noms des sites."
        : $"{_filter.EncryptedQueries:N0} question(s) envoyée(s) chiffrée(s) à {_filter.EncryptedUpstream.Name}" +
          (_filter.EncryptedFailures > 0 ? $" · {_filter.EncryptedFailures:N0} repassée(s) en clair (service injoignable)" : "");

    public ObservableCollection<SourceViewModel> Sources { get; } = [];
    public ObservableCollection<string> Exceptions { get; } = [];

    /// <summary>Les derniers domaines bloqués par le filtre, le plus récent en haut.</summary>
    public ObservableCollection<BlockedDomain> RecentBlocked { get; } = [];

    public RelayCommand CheckCommand { get; }
    public RelayCommand AddExceptionCommand { get; }
    public RelayCommand RemoveExceptionCommand { get; }

    public bool IsAdmin { get; }
    public bool IsBusy { get => _isBusy; private set => Set(ref _isBusy, value); }

    /// <summary>Le filtre DNS tourne et Windows lui envoie ses requêtes.</summary>
    public bool BlockingActive
    {
        get => _blockingActive;
        private set
        {
            if (!Set(ref _blockingActive, value)) return;
            if (value) _statsTimer.Start(); else _statsTimer.Stop();
            RaiseCountChanged();
            OnPropertyChanged(nameof(EncryptedStatus));
        }
    }

    /// <summary>Ce que fait le filtre en ce moment, en une phrase.</summary>
    public string Status =>
        BlockingActive ? $"Filtre DNS actif : {_blockableCount:N0} domaines bloqués"
        : _blockableCount > 0 ? $"{_blockableCount:N0} domaines seront bloqués quand la protection sera activée"
        : "Aucune liste de domaines cochée";

    /// <summary>Sous le titre : taille des listes, et activité du filtre quand il tourne.</summary>
    public string CountText =>
        $"{_blockableCount:N0} domaines (sans doublons)" +
        (BlockingActive ? $"  ·  {_filter.Queries:N0} requêtes DNS, {_filter.Blocked:N0} bloquées depuis le lancement" : "");

    /// <summary>
    /// Protection activée mais filtre pas encore lancé alors que des listes de domaines sont cochées
    /// (cochées sans droits administrateur) : il faut appliquer les changements.
    /// </summary>
    public bool HasPendingChanges => !BlockingActive && _blockableCount > 0;

    /// <summary>Domaines que les listes cochées bloquent (sans doublons ni exceptions).</summary>
    public int BlockableCount => _blockableCount;

    /// <summary>Nombre de domaines bloqués en ce moment.</summary>
    public int BlockedDomainCount => BlockingActive ? _blockableCount : 0;

    public string CheckInput { get => _checkInput; set => Set(ref _checkInput, value); }
    public string CheckResult { get => _checkResult; private set => Set(ref _checkResult, value); }
    public string NewException { get => _newException; set => Set(ref _newException, value); }
    public string? SelectedException { get => _selectedException; set => Set(ref _selectedException, value); }

    // ---- Démarrage ----

    public async Task InitializeAsync()
    {
        // Les listes du cache initial (livré avec le logiciel) ne sont lues que cochées.
        var loaded = await Task.Run(() => Sources
            .Where(s => s.Enabled || s.Source.IsBundled || _collector.IsCached(s.Source))
            .Select(s => LoadLocal(s.Source)).OfType<DomainSnapshot>().ToList());
        foreach (var snapshot in loaded)
        {
            _snapshots[snapshot.Source.Id] = snapshot;
            var vm = Sources.First(s => s.Source == snapshot.Source);
            vm.Show(snapshot);
            vm.Status = snapshot.Source.IsBundled ? "Intégrée" : "En cache";
        }
        Recount();

        // Ancien blocage par le fichier hosts encore en place : retiré à la prochaine activation (droits administrateur).
        try { _legacyHostsCount = await Task.Run(_hosts.CountEntries); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { _legacyHostsCount = 0; }

        // Le DNS de Windows pointe encore vers le filtre (protection restée active) : on le relance, sans droits admin.
        if (_redirect.IsActive)
        {
            try
            {
                StartFilter();
                BlockingActive = true;
            }
            catch (System.Net.Sockets.SocketException ex)
            {
                _setStatus("Filtre DNS : " + ex.Message + " Windows utilise ton DNS habituel en attendant (sans filtrage).");
            }
        }
        if (_legacyHostsCount > 0)
            _setStatus($"L'ancien blocage par fichier hosts ({_legacyHostsCount:N0} domaines) sera retiré à la prochaine activation " +
                       "de la protection : le filtre DNS le remplace.");
    }

    /// <summary>Lance le serveur (si besoin) avec les listes cochées et les vrais serveurs DNS.</summary>
    private void StartFilter()
    {
        _filter.Upstreams = _redirect.Upstreams();
        _filter.Matcher = new DomainMatcher(BuildBlocklist(), _settings.DomainWhitelist);
        _filter.EncryptedUpstream = EncryptedDns.Find(_settings.EncryptedDnsProvider);
        _filter.BlockFirefoxDoh = _settings.BlockFirefoxDoh;
        _filter.Start();
    }

    /// <summary>Listes cochées trop vieilles (plus de 12 h) : à retélécharger.</summary>
    public List<SourceViewModel> StaleSources() => Sources.Where(s => s.Enabled && IsStale(s.Source)).ToList();

    /// <summary>Listes cochées jamais téléchargées.</summary>
    public List<SourceViewModel> MissingSources() =>
        Sources.Where(s => s.Enabled && !_snapshots.ContainsKey(s.Source.Id) && !s.Source.IsLocalFile).ToList();

    private DomainSnapshot? LoadLocal(BlocklistSource source)
    {
        try
        {
            return source.IsBundled ? BlocklistCollector.LoadBundledDomains(source) : _collector.LoadDomainsFromCache(source);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private bool IsStale(BlocklistSource source) =>
        !source.IsLocalFile
        && (!_snapshots.TryGetValue(source.Id, out var s) || _settings.IsOutdated(s.LastUpdated, DateTime.Now));

    // ---- Listes ----

    /// <summary>Télécharge une liste (un nouvel essai si le réseau flanche). La barre de chargement est gérée par l'appelant.</summary>
    public async Task UpdateOneAsync(SourceViewModel vm)
    {
        if (vm.Source.IsLocalFile) return;
        // Pas encore chargée mais livrée avec le logiciel (cache initial) : lue sans réseau.
        if (!_snapshots.ContainsKey(vm.Source.Id) && _collector.HasLocalCopy(vm.Source)
            && await Task.Run(() => LoadLocal(vm.Source)) is { } local)
        {
            _snapshots[vm.Source.Id] = local;
            vm.Show(local);
            vm.HasError = false;
            vm.Status = "En cache";
            return;
        }
        vm.Status = "Téléchargement…";
        vm.HasError = false;
        try
        {
            var snapshot = await Downloads.WithRetryAsync(() => Task.Run(() => _collector.DownloadDomainsAsync(vm.Source)));
            _snapshots[vm.Source.Id] = snapshot;
            vm.Show(snapshot);
            vm.Status = "À jour";
        }
        catch (Exception ex) when (Downloads.IsDownloadError(ex))
        {
            vm.HasError = true;
            vm.Status = Downloads.Describe(ex);
        }
    }

    private async void OnSourceToggled(SourceViewModel vm)
    {
        try
        {
            _saveSettings();
            if (vm.Enabled && !_snapshots.ContainsKey(vm.Source.Id) && !vm.Source.IsLocalFile)
            {
                await _downloadLists([vm]); // charge (ou télécharge) puis met la protection à jour, avec la barre
                return;
            }
            Recount();
            await ReapplyAsync();
        }
        catch (Exception ex)
        {
            ShowError(ex);
        }
    }

    /// <summary>
    /// Après un changement de listes ou d'exceptions. Filtre lancé : il a déjà les nouvelles listes (<see cref="Recount"/>),
    /// on vide seulement le cache DNS de Windows. Protection activée sans filtre : on le lance (droits administrateur).
    /// </summary>
    private async Task ReapplyAsync()
    {
        if (BlockingActive)
        {
            await Task.Run(HostsFileBlocker.FlushDnsCache);
            _setStatus(Status + ".");
            return;
        }
        if (!_protectionActive() || !IsAdmin || _blockableCount == 0) return;
        await _progress.RunAsync("Lancement du filtre DNS", ApplyAsync, () => (Status + ".", false));
        _setStatus(Status + ".");
    }

    private IReadOnlyList<string> BuildBlocklist() => DomainBlocklist.Build(_snapshots.Values, _settings.DomainWhitelist);

    /// <summary>Décoche toutes les listes de domaines (le filtre, s'il tourne, ne bloque plus rien).</summary>
    public void UncheckAll()
    {
        foreach (var vm in Sources) vm.SetEnabledQuietly(false);
        _saveSettings();
        Recount();
    }

    /// <summary>Recalcule les domaines bloqués après un changement ; le filtre, s'il tourne, les applique aussitôt.</summary>
    public void Recount()
    {
        var domains = BuildBlocklist();
        _blockableCount = domains.Count;
        if (_filter.IsRunning) _filter.Matcher = new DomainMatcher(domains, _settings.DomainWhitelist);
        RaiseCountChanged();
    }

    private void RaiseCountChanged()
    {
        OnPropertyChanged(nameof(Status));
        OnPropertyChanged(nameof(CountText));
        OnPropertyChanged(nameof(HasPendingChanges));
    }

    // ---- Blocage (filtre DNS) ----

    /// <summary>
    /// Met le filtre en accord avec les listes cochées : lancé et DNS de Windows redirigé s'il y a des domaines,
    /// arrêté et DNS d'origine remis s'il n'y en a plus. Avance dans l'étape en cours de la barre de chargement.
    /// </summary>
    public Task ApplyAsync() => RunBusyAsync(async () =>
    {
        Recount();
        if (_blockableCount == 0)
        {
            if (BlockingActive && IsAdmin) await DeactivateAsync();
            else await RemoveLegacyHostsAsync();
            return;
        }

        _progress.Step(0, $"Lancement du filtre DNS ({_blockableCount:N0} domaines)…");
        if (!_filter.IsRunning) await Task.Run(StartFilter);

        if (!_redirect.IsActive)
        {
            _progress.Step(0.3, "Envoi des requêtes DNS de Windows vers le filtre (ton DNS habituel reste en secours)…", indeterminate: true);
            bool ipv6 = _filter.ListensOnIpv6;
            await Task.Run(() => _redirect.Redirect(ipv6));
            _filter.Upstreams = _redirect.Upstreams();
        }
        await RemoveLegacyHostsAsync();
        BlockingActive = true;
        _progress.Step(1, $"Filtre DNS actif : {_blockableCount:N0} domaines bloqués.");
    });

    /// <summary>
    /// Arrête le filtre et remet les réglages DNS d'origine de Windows (droits administrateur).
    /// Renvoie le nombre de domaines qui étaient bloqués.
    /// </summary>
    public async Task<int> DeactivateAsync()
    {
        int blocked = BlockedDomainCount;
        await RunBusyAsync(async () =>
        {
            _progress.Step(0, "Remise des réglages DNS d'origine de Windows…", indeterminate: true);
            await Task.Run(_redirect.Restore);
            _filter.Stop();
            BlockingActive = false;
            await RemoveLegacyHostsAsync();
            _progress.Step(1, $"Filtre DNS arrêté : {blocked:N0} domaines ne sont plus bloqués, DNS de Windows remis comme avant.");
        });
        return blocked;
    }

    /// <summary>L'ancien blocage par le fichier hosts (avant le filtre DNS) : sa section est retirée, le fichier redevient comme avant.</summary>
    private async Task RemoveLegacyHostsAsync()
    {
        if (_legacyHostsCount == 0 || !IsAdmin) return;
        _progress.Step(0.6, $"Retrait de l'ancien blocage du fichier hosts ({_legacyHostsCount:N0} domaines)…", indeterminate: true);
        try
        {
            await Task.Run(() => _hosts.RemoveAll());
            _legacyHostsCount = 0;
        }
        catch (IOException ex)
        {
            _setStatus("Ancien blocage du fichier hosts pas encore retiré : " + ex.Message);
        }
    }

    // ---- Vérifier un domaine ----

    private void Check()
    {
        string input = CheckInput.Trim();
        if (Uri.TryCreate(input, UriKind.Absolute, out var uri) && uri.Host.Length > 0) input = uri.Host; // URL collée
        string domain = DomainListParser.Normalize(input);
        if (!DomainListParser.IsValidDomain(domain))
        {
            CheckResult = "Nom de domaine invalide (exemple : exemple.com).";
            return;
        }

        var exceptions = _settings.DomainWhitelist.Select(DomainListParser.Normalize).ToHashSet();
        if (DomainBlocklist.IsCoveredBy(domain, exceptions))
        {
            CheckResult = "Dans tes exceptions : jamais bloqué.";
            return;
        }

        var matches = DomainBlocklist.Match(_snapshots.Values, domain);
        CheckResult = matches.Count == 0
            ? "✔ Absent de toutes les listes de domaines actives."
            : $"⚠ Présent dans : {string.Join(", ", matches.Select(m => m.Name))}" +
              (BlockingActive ? "  →  bloqué par le filtre DNS" : "  →  serait bloqué (protection désactivée)");
    }

    // ---- Exceptions ----

    private async Task AddExceptionAsync()
    {
        string domain = DomainListParser.Normalize(NewException);
        if (!DomainListParser.IsValidDomain(domain))
        {
            MessageBox.Show("Format attendu : exemple.com (couvre aussi les sous-domaines).", "Exceptions");
            return;
        }
        if (_settings.DomainWhitelist.Contains(domain)) return;

        _settings.DomainWhitelist.Add(domain);
        Exceptions.Add(domain);
        NewException = "";
        await OnExceptionsChangedAsync();
    }

    private async Task RemoveExceptionAsync()
    {
        if (SelectedException is not string domain) return;
        _settings.DomainWhitelist.Remove(domain);
        Exceptions.Remove(domain);
        await OnExceptionsChangedAsync();
    }

    private async Task OnExceptionsChangedAsync()
    {
        _saveSettings();
        Recount();
        await ReapplyAsync();
    }

    // ---- Divers ----

    private async Task RunBusyAsync(Func<Task> action)
    {
        if (IsBusy) { await action(); return; } // déjà dans une opération (appel imbriqué)
        IsBusy = true;
        try { await action(); }
        finally { IsBusy = false; }
    }

    private void ShowError(Exception ex)
    {
        string message = ex is UnauthorizedAccessException
            ? "Accès refusé (droits administrateur nécessaires)."
            : ex.Message;
        _setStatus("Erreur : " + message);
        MessageBox.Show(message, "NewGenPeerBlock", MessageBoxButton.OK, MessageBoxImage.Error);
    }
}

/// <summary>Une ligne de « Bloqués récemment ».</summary>
public sealed record BlockedDomain(DateTime Time, string Name)
{
    public string TimeText => Time.ToString("HH:mm:ss");
}
