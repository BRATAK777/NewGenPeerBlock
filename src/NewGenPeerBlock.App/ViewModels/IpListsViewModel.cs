using System.Collections.ObjectModel;
using System.IO;
using System.Net.Http;
using System.Windows;
using System.Windows.Data;
using NewGenPeerBlock.Core.Lists;
using NewGenPeerBlock.Core.Net;
using NewGenPeerBlock.Core.Settings;

namespace NewGenPeerBlock.App.ViewModels;

/// <summary>
/// Les listes d'adresses IP (onglet « Listes ») : sources à cocher, chargement depuis le disque,
/// téléchargement, listes personnelles, seuil, et la base de menaces qui en sort
/// (ce que le pare-feu bloque, ce que la surveillance signale, « Vérifier une IP »).
/// Le pendant de <see cref="DomainsViewModel"/> pour les noms de domaine.
/// </summary>
public sealed class IpListsViewModel : ObservableObject
{
    private readonly AppSettings _settings;
    private readonly BlocklistCollector _collector;
    private readonly Dictionary<string, SourceSnapshot> _snapshots = [];
    private readonly Func<bool> _isBusy;
    private readonly Func<Func<Task>, Task> _runBusy;
    private readonly Action<string> _setStatus;
    private readonly Action _save;
    private readonly Action<Exception> _showError;
    private readonly Func<IReadOnlyList<SourceViewModel>, Task> _downloadLists;
    private readonly Func<Task> _reapplyFirewall;

    private string _listsStatus = "";
    private string _lastUpdateText = "Listes jamais téléchargées";
    private string _checkIpInput = "";
    private string _checkIpResult = "";
    private string _listFilter = "";
    private string _newListUrl = "";
    private SourceViewModel? _selectedSource;

    // Listes officielles d'Amazon, Google… gardées en mémoire pour repérer les listes périmées.
    private readonly Dictionary<string, (RangeSet Ranges, DateTime? Date)> _references = [];
    private int _staleVersion;

    /// <param name="downloadLists">Charge ou télécharge des listes avec la barre, puis met la protection à jour.</param>
    /// <param name="reapplyFirewall">Protection activée : le pare-feu suit tout de suite les listes cochées.</param>
    public IpListsViewModel(AppSettings settings, BlocklistCollector collector,
                            Func<bool> isBusy, Func<Func<Task>, Task> runBusy,
                            Action<string> setStatus, Action save, Action<Exception> showError,
                            Func<IReadOnlyList<SourceViewModel>, Task> downloadLists, Func<Task> reapplyFirewall)
    {
        _settings = settings;
        _collector = collector;
        _isBusy = isBusy;
        _runBusy = runBusy;
        _setStatus = setStatus;
        _save = save;
        _showError = showError;
        _downloadLists = downloadLists;
        _reapplyFirewall = reapplyFirewall;

        // Menaces, puis pays, organisations et FAI à jour (désactivés par défaut : filtrage volontaire).
        foreach (var source in DefaultSources.Create().Concat(GeoSources.Create()).Concat(OrganizationSources.Create()).Concat(IspSources.Create()))
        {
            source.Enabled = settings.EnabledSources.TryGetValue(source.Id, out bool enabled) ? enabled : source.EnabledByDefault;
            Sources.Add(new SourceViewModel(source, OnSourceToggled));
        }
        foreach (var custom in settings.CustomLists)
        {
            var source = CreateCustomSource(custom);
            source.Enabled = !settings.EnabledSources.TryGetValue(custom.Id, out bool enabled) || enabled;
            Sources.Add(new SourceViewModel(source, OnSourceToggled));
        }
        // Listes livrées avec le logiciel (dossier "lists" à côté de l'exe), désactivées par défaut.
        // Les listes de domaines vont dans l'onglet "Domaines".
        foreach (var source in BundledLists.Discover(BundledLists.DefaultFolder).Where(s => s.Kind != ListKind.Domains))
        {
            source.Enabled = settings.EnabledSources.TryGetValue(source.Id, out bool enabled) && enabled;
            Sources.Add(new SourceViewModel(source, OnSourceToggled));
        }
        Whitelist = Core.Lists.Whitelist.Build(settings.Whitelist);

        CheckIpCommand = new RelayCommand(CheckIp);
        IncreaseThresholdCommand = new RelayCommand(() => ChangeThresholdAsync(+1), () => !_isBusy() && MinListsToBlock < 5, showError);
        DecreaseThresholdCommand = new RelayCommand(() => ChangeThresholdAsync(-1), () => !_isBusy() && MinListsToBlock > 1, showError);
        ImportFileCommand = new RelayCommand(ImportFileAsync, () => !_isBusy(), showError);
        AddUrlCommand = new RelayCommand(AddUrlAsync, () => !_isBusy() && !string.IsNullOrWhiteSpace(NewListUrl), showError);
        RemoveCustomListCommand = new RelayCommand(RemoveCustomListAsync, () => !_isBusy() && SelectedSource?.Source.IsCustom == true, showError);

        // Filtre de l'onglet Listes (plus de 200 listes avec les organisations, FAI et pays).
        CollectionViewSource.GetDefaultView(Sources).Filter = item =>
            string.IsNullOrWhiteSpace(ListFilter) || item is SourceViewModel vm
            && (vm.Name.Contains(ListFilter.Trim(), StringComparison.CurrentCultureIgnoreCase)
                || vm.Category.Contains(ListFilter.Trim(), StringComparison.CurrentCultureIgnoreCase));
    }

    public ObservableCollection<SourceViewModel> Sources { get; } = [];

    /// <summary>Listes cochées qui bloquent des adresses d'Amazon, Google… : périmées, faux positifs probables.</summary>
    public ObservableCollection<StaleOverlap> StaleLists { get; } = [];

    public RelayCommand CheckIpCommand { get; }
    public RelayCommand IncreaseThresholdCommand { get; }
    public RelayCommand DecreaseThresholdCommand { get; }
    public RelayCommand ImportFileCommand { get; }
    public RelayCommand AddUrlCommand { get; }
    public RelayCommand RemoveCustomListCommand { get; }

    /// <summary>Les listes chargées, pour savoir dans lesquelles une adresse apparaît.</summary>
    public ThreatDatabase Database { get; private set; } = ThreatDatabase.Empty;

    /// <summary>Jamais bloqué : réseaux réservés, exceptions de l'utilisateur, listes d'autorisation cochées.</summary>
    public IpSet Whitelist { get; private set; }

    /// <summary>Ce que les listes cochées bloquent, avec le seuil et la liste blanche.</summary>
    public ulong BlockableAddresses { get; private set; }
    public int BlockableRanges6 { get; private set; }

    /// <summary>La base vient d'être recalculée (une liste cochée, chargée, le seuil, la liste blanche…).</summary>
    public event Action? Changed;

    public int MinListsToBlock => _settings.MinListsToBlock;

    public string ListsStatus { get => _listsStatus; private set => Set(ref _listsStatus, value); }
    public string LastUpdateText { get => _lastUpdateText; private set => Set(ref _lastUpdateText, value); }
    public string CheckIpInput { get => _checkIpInput; set => Set(ref _checkIpInput, value); }
    public string CheckIpResult { get => _checkIpResult; private set => Set(ref _checkIpResult, value); }
    public SourceViewModel? SelectedSource { get => _selectedSource; set => Set(ref _selectedSource, value); }
    public string NewListUrl { get => _newListUrl; set => Set(ref _newListUrl, value); }

    public string ListFilter
    {
        get => _listFilter;
        set
        {
            if (Set(ref _listFilter, value)) CollectionViewSource.GetDefaultView(Sources).Refresh();
        }
    }

    /// <summary>Adresses à bloquer en ce moment (calcul fait hors du thread de l'interface par l'appelant).</summary>
    public IpSet BuildBlocklist() => Database.BuildBlocklist(MinListsToBlock, Whitelist);

    public bool IsLoaded(SourceViewModel vm) => _snapshots.ContainsKey(vm.Source.Id);

    /// <summary>Listes cochées pas encore chargées.</summary>
    public List<SourceViewModel> MissingSources() => Sources.Where(s => s.Enabled && !IsLoaded(s)).ToList();

    /// <summary>Listes cochées trop vieilles (plus de 12 h) : à retélécharger.</summary>
    public List<SourceViewModel> StaleSources() => Sources.Where(s => s.Enabled && IsStale(s.Source)).ToList();

    /// <summary>Bouton « Mettre à jour » : toutes les listes cochées qui viennent d'Internet.</summary>
    public List<SourceViewModel> EnabledSources() => Sources.Where(s => s.Enabled).ToList();

    public void UncheckAll()
    {
        foreach (var vm in Sources) vm.SetEnabledQuietly(false);
    }

    // ---- Chargement ----

    /// <summary>Charge le cache disque et les listes intégrées cochées (démarrage rapide, même hors ligne).</summary>
    public async Task InitializeAsync()
    {
        // Une liste intégrée désactivée n'est lue que le jour où on la coche.
        foreach (var vm in Sources.Where(s => s.Source.IsBundled)) vm.Status = LocalStatus(vm.Source);
        // Les listes livrées dans le cache initial ne sont lues que cochées (sinon plus de 200 listes à lire au démarrage).
        var cached = await Task.Run(() => Sources
            .Where(s => s.Enabled || (!s.Source.IsBundled && _collector.IsCached(s.Source)))
            .Select(s => LoadLocal(s.Source))
            .OfType<SourceSnapshot>()
            .ToList());

        foreach (var snapshot in cached)
        {
            _snapshots[snapshot.Source.Id] = snapshot;
            var vm = Sources.First(s => s.Source == snapshot.Source);
            vm.Show(snapshot);
            vm.Status = LocalStatus(snapshot.Source);
        }
        RebuildDatabase();
    }

    private bool IsStale(BlocklistSource source) =>
        !source.IsLocalFile
        && (!_snapshots.TryGetValue(source.Id, out var s) || _settings.IsOutdated(s.LastUpdated, DateTime.Now));

    /// <summary>Télécharge une liste (un nouvel essai si le réseau flanche). La barre de chargement est gérée par l'appelant.</summary>
    public async Task UpdateOneAsync(SourceViewModel vm)
    {
        // Pas encore chargée mais déjà sur le disque (liste intégrée, cache, ou cache initial livré avec le
        // logiciel) : on la lit, sans réseau. Elle sera mise à jour avec les autres au prochain démarrage.
        if (!IsLoaded(vm) && (vm.Source.IsBundled || _collector.HasLocalCopy(vm.Source)))
        {
            vm.Status = "Lecture…";
            if (await Task.Run(() => LoadLocal(vm.Source)) is { } snapshot)
            {
                _snapshots[vm.Source.Id] = snapshot;
                vm.Show(snapshot);
                if (!vm.Source.IsLocalFile)
                {
                    vm.HasError = false;
                    vm.Status = LocalStatus(vm.Source);
                    return;
                }
            }
        }
        if (vm.Source.IsLocalFile)
        {
            vm.Status = IsLoaded(vm) ? LocalStatus(vm.Source)
                : vm.Source.IsBundled ? "Fichier illisible" : "Fichier introuvable : réimporte-le";
            vm.HasError = !IsLoaded(vm);
            return;
        }

        vm.Status = "Téléchargement…";
        vm.HasError = false;
        try
        {
            var snapshot = await Downloads.WithRetryAsync(() => Task.Run(() => _collector.DownloadAsync(vm.Source)));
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
            _save();
            if (vm.Enabled && !IsLoaded(vm))
            {
                await _downloadLists([vm]); // télécharge puis met la protection à jour, avec la barre
                return;
            }
            RebuildDatabase();
            await _reapplyFirewall();
        }
        catch (Exception ex)
        {
            _showError(ex);
        }
    }

    private SourceSnapshot? LoadLocal(BlocklistSource source)
    {
        try
        {
            return source.IsBundled ? BlocklistCollector.LoadBundled(source) : _collector.LoadFromCache(source);
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static string LocalStatus(BlocklistSource source) =>
        source.IsBundled ? (source.Kind == ListKind.Allow ? "Intégrée · autorise" : "Intégrée")
        : source.IsLocalFile ? "Fichier local"
        : "En cache";

    /// <summary>Recalcule la base de menaces, la liste blanche et les compteurs après tout changement.</summary>
    public void RebuildDatabase()
    {
        // Liste blanche = réseaux réservés + exceptions de l'utilisateur + listes d'autorisation activées.
        var allowLists = _snapshots.Values
            .Where(s => s.Source.Enabled && s.Source.Kind == ListKind.Allow)
            .Select(s => s.All);
        Whitelist = allowLists.Aggregate(Core.Lists.Whitelist.Build(_settings.Whitelist), (acc, r) => acc.Union(r));

        Database = new ThreatDatabase(_snapshots.Values);
        var blockable = BuildBlocklist();
        BlockableAddresses = blockable.V4.AddressCount;
        BlockableRanges6 = blockable.V6.Count;

        var enabled = Sources.Where(s => s.Enabled).ToList();
        int upToDate = enabled.Count(s => !s.HasError && !IsStale(s.Source));
        int failed = enabled.Count(s => s.HasError);
        int disabled = Sources.Count - enabled.Count;
        ListsStatus = $"{enabled.Count} listes actives : {upToDate} à jour, {failed} en échec, {disabled} désactivées";

        var last = _snapshots.Values.Where(s => s.Source.Enabled).Max(s => s.LastUpdated);
        LastUpdateText = last is null ? "Listes jamais téléchargées" : $"Dernière mise à jour : {last:dddd d MMMM yyyy à HH:mm}";
        Changed?.Invoke();
        _ = CheckStaleListsAsync(download: false);
    }

    // ---- Listes périmées ----

    /// <summary>
    /// Compare les listes cochées aux listes officielles d'Amazon, Google, Cloudflare et Microsoft
    /// (voir <see cref="StaleListCheck"/>) et met <see cref="StaleLists"/> à jour.
    /// <paramref name="download"/> : télécharge les références absentes ou vieilles de plus d'une semaine
    /// (sinon, seulement celles déjà sur le disque). Une référence injoignable est simplement ignorée.
    /// </summary>
    public async Task<IReadOnlyList<StaleOverlap>> CheckStaleListsAsync(bool download)
    {
        int version = ++_staleVersion;
        try
        {
            await LoadReferencesAsync(download);
            var lists = _snapshots.Values.Where(s => s.Source.Enabled).ToList();
            var references = StaleListCheck.References
                .Where(r => _references.ContainsKey(r.Source.Id))
                .Select(r => (r.Owner, r.Keyword, _references[r.Source.Id].Ranges))
                .ToList();
            var found = await Task.Run(() => StaleListCheck.Find(lists, references));
            if (version == _staleVersion) // un calcul plus récent a été lancé entre-temps : il gagne
            {
                StaleLists.Clear();
                foreach (var overlap in found) StaleLists.Add(overlap);
            }
            return found;
        }
        catch (Exception ex) when (ex is IOException or InvalidDataException or UnauthorizedAccessException)
        {
            return StaleLists.ToList();
        }
    }

    private async Task LoadReferencesAsync(bool download)
    {
        foreach (var reference in StaleListCheck.References)
        {
            var source = reference.Source;
            if (!_references.TryGetValue(source.Id, out var known)
                && await Task.Run(() => _collector.LoadFromCache(source)) is { } cached)
                _references[source.Id] = known = (cached.Ranges, cached.LastUpdated);

            bool tooOld = known.Date is null || DateTime.Now - known.Date > StaleListCheck.ReferenceMaxAge;
            if (!download || !tooOld) continue;
            try
            {
                var snapshot = await Task.Run(() => _collector.DownloadAsync(source));
                _references[source.Id] = (snapshot.Ranges, snapshot.LastUpdated);
            }
            catch (Exception ex) when (Downloads.IsDownloadError(ex))
            {
                // Pas de réseau, ou serveur bloqué : on garde l'ancienne copie s'il y en a une.
            }
        }
    }

    // ---- Seuil ----

    private async Task ChangeThresholdAsync(int delta)
    {
        _settings.MinListsToBlock = Math.Clamp(_settings.MinListsToBlock + delta, 1, 5);
        _save();
        OnPropertyChanged(nameof(MinListsToBlock));
        RebuildDatabase();
        await _reapplyFirewall();
    }

    /// <summary>Un profil remet le seuil à 1.</summary>
    public void ResetThreshold()
    {
        _settings.MinListsToBlock = 1;
        OnPropertyChanged(nameof(MinListsToBlock));
    }

    // ---- Vérifier une IP ----

    private void CheckIp()
    {
        if (!NetAddress.TryParse(CheckIpInput, out var ip))
        {
            CheckIpResult = "Adresse IP invalide (exemples : 185.220.101.1 ou 2001:db8::1).";
            return;
        }
        if (Core.Lists.Whitelist.Reserved.Contains(ip))
        {
            CheckIpResult = "Réseau réservé (LAN, loopback…) ou DNS public : jamais bloqué.";
            return;
        }
        if (Whitelist.Contains(ip))
        {
            CheckIpResult = "Dans ta liste blanche : jamais bloquée.";
            return;
        }

        var matches = Database.Match(ip);
        if (matches.Count == 0)
        {
            CheckIpResult = "✔ Absente de toutes les listes actives.";
            return;
        }

        // Le seuil compte les sources indépendantes, pas les listes : un agrégat qui reprend
        // une autre liste cochée n'est pas une preuve de plus.
        int sources = ThreatDatabase.IndependentSources(matches).Count;
        string reason = matches.Any(m => m.IsFilter)
            ? "filtre coché (pays, organisation ou FAI), bloqué sans seuil"
            : $"{sources} source(s) indépendante(s) pour un seuil de {MinListsToBlock}";
        string verdict = ThreatDatabase.IsBlocked(matches, MinListsToBlock) ? "bloquée" : "pas bloquée";
        string range = Database.RangeName(ip) is { } name ? $" (plage « {name} »)" : "";
        CheckIpResult = $"⚠ Présente dans {matches.Count} liste(s) : {string.Join(", ", matches.Select(m => m.Name))}{range}" +
                        $"  →  {reason}  →  {verdict}";
    }

    // ---- Listes personnelles (fichier importé ou URL) ----

    private static BlocklistSource CreateCustomSource(CustomListSetting setting) => new()
    {
        Id = setting.Id,
        Name = setting.Name,
        Url = setting.Url,
        Category = string.IsNullOrEmpty(setting.Url) ? "Fichier importé"
            : setting.Url.StartsWith("https://stat.ripe.net/", StringComparison.Ordinal) ? "Organisation (AS ajouté)"
            : "URL personnelle",
        Description = string.IsNullOrEmpty(setting.Url)
            ? $"Importée depuis {setting.Origin}"
            : $"Ajoutée par URL : {setting.Url}",
        IsCustom = true,
        IsFilter = setting.Url?.StartsWith("https://stat.ripe.net/", StringComparison.Ordinal) == true, // AS ajouté = organisation
    };

    /// <summary>Importe un fichier .txt, .p2p, .netset, .gz ou .zip (formats lus : voir IpListParser).</summary>
    private async Task ImportFileAsync()
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Importer une liste d'adresses IP",
            Filter = "Listes d'IP (*.txt;*.p2p;*.dat;*.netset;*.ipset;*.gz;*.zip)|*.txt;*.p2p;*.dat;*.netset;*.ipset;*.gz;*.zip|Tous les fichiers (*.*)|*.*",
        };
        if (dialog.ShowDialog() != true) return;

        string name = Path.GetFileNameWithoutExtension(dialog.FileName);
        if (name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase) || name.EndsWith(".p2p", StringComparison.OrdinalIgnoreCase))
            name = Path.GetFileNameWithoutExtension(name);

        var setting = new CustomListSetting
        {
            Id = "custom-" + Guid.NewGuid().ToString("N")[..8],
            Name = name,
            Origin = dialog.FileName,
        };
        var source = CreateCustomSource(setting);
        source.Enabled = true;

        await _runBusy(async () =>
        {
            _setStatus($"Import de {Path.GetFileName(dialog.FileName)}…");
            var snapshot = await Task.Run(() => _collector.ImportFileAsync(source, dialog.FileName));
            if (snapshot.All.Count == 0)
            {
                _collector.DeleteCache(source);
                MessageBox.Show("Aucune adresse IP reconnue dans ce fichier.", "Importer une liste");
                return;
            }
            await AddCustomSourceAsync(setting, source, snapshot);
        });
    }

    private async Task AddUrlAsync()
    {
        string url = NewListUrl.Trim();
        string? name = null;

        // "AS32934" : toutes les plages d'une organisation, d'après son numéro de système autonome.
        if (OrganizationSources.TryParseAsn(url, out int asn))
        {
            string? holder = null;
            try { holder = await Task.Run(() => _collector.GetAsHolderAsync(asn)); }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException or System.Text.Json.JsonException) { }
            name = $"AS{asn}" + (string.IsNullOrWhiteSpace(holder) ? "" : $" · {holder}");
            url = OrganizationSources.RipeStatUrl(asn);
        }

        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
        {
            MessageBox.Show("Adresse invalide. Exemples : https://exemple.org/liste.txt, ou un numéro d'AS comme AS32934.", "Ajouter une liste");
            return;
        }

        var setting = new CustomListSetting
        {
            Id = "custom-" + Guid.NewGuid().ToString("N")[..8],
            Name = name ?? uri.Host + " · " + Path.GetFileName(uri.AbsolutePath),
            Url = url,
            Origin = url,
        };
        var source = CreateCustomSource(setting);
        source.Enabled = true;

        await _runBusy(async () =>
        {
            _setStatus($"Téléchargement de {url}…");
            SourceSnapshot snapshot;
            try
            {
                snapshot = await Task.Run(() => _collector.DownloadAsync(source));
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
            {
                MessageBox.Show($"Téléchargement impossible : {ex.Message}", "Ajouter une liste");
                return;
            }
            if (snapshot.All.Count == 0)
            {
                _collector.DeleteCache(source);
                MessageBox.Show("Aucune adresse IP reconnue à cette adresse.", "Ajouter une liste");
                return;
            }
            NewListUrl = "";
            await AddCustomSourceAsync(setting, source, snapshot);
        });
    }

    private async Task AddCustomSourceAsync(CustomListSetting setting, BlocklistSource source, SourceSnapshot snapshot)
    {
        _settings.CustomLists.Add(setting);
        var vm = new SourceViewModel(source, OnSourceToggled);
        vm.Show(snapshot);
        vm.Status = source.IsLocalFile ? "Fichier local" : "À jour";
        Sources.Add(vm);
        _snapshots[source.Id] = snapshot;
        SelectedSource = vm;
        _save();
        RebuildDatabase();

        _setStatus($"Liste « {source.Name} » ajoutée : {snapshot.Ranges.Count:N0} plages, {snapshot.Ranges.AddressCount:N0} adresses.");
        await _reapplyFirewall();
    }

    private async Task RemoveCustomListAsync()
    {
        if (SelectedSource is not { Source.IsCustom: true } vm) return;
        if (MessageBox.Show($"Supprimer la liste « {vm.Name} » ?", "Supprimer une liste",
                MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
            return;

        _settings.CustomLists.RemoveAll(c => c.Id == vm.Source.Id);
        _settings.EnabledSources.Remove(vm.Source.Id);
        _snapshots.Remove(vm.Source.Id);
        _collector.DeleteCache(vm.Source);
        Sources.Remove(vm);
        _save();
        RebuildDatabase();
        await _reapplyFirewall();
    }
}
