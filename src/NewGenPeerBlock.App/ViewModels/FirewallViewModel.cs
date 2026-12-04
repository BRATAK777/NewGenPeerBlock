using NewGenPeerBlock.Core.Firewall;
using NewGenPeerBlock.Core.Lists;
using NewGenPeerBlock.Core.Net;
using NewGenPeerBlock.Core.Settings;

namespace NewGenPeerBlock.App.ViewModels;

/// <summary>
/// Le blocage des adresses IP par le pare-feu Windows : écrit et retire nos règles, avec la barre de
/// chargement, et sait si elles sont encore en accord avec les listes cochées.
/// Le pendant du filtre DNS de <see cref="DomainsViewModel"/>.
/// </summary>
public sealed class FirewallViewModel : ObservableObject
{
    private readonly WindowsFirewallBlocker _firewall = new();
    private readonly FirewallLogging _logging = new(AppPaths.FirewallLogBackupFile);
    private readonly AppSettings _settings;
    private readonly IpListsViewModel _lists;
    private readonly ProgressViewModel _progress;
    private readonly Action<string> _setStatus;
    private readonly Action _save;
    private bool _blockingActive;
    private int _ruleCount;

    public FirewallViewModel(AppSettings settings, IpListsViewModel lists, ProgressViewModel progress, Action<string> setStatus, Action save)
    {
        _settings = settings;
        _lists = lists;
        _progress = progress;
        _setStatus = setStatus;
        _save = save;
    }

    /// <summary>Nos règles sont dans le pare-feu.</summary>
    public bool BlockingActive { get => _blockingActive; private set => Set(ref _blockingActive, value); }

    public int RuleCount => _ruleCount;

    /// <summary>Adresses bloquées en ce moment (0 si le pare-feu ne bloque pas).</summary>
    public ulong BlockedAddresses => BlockingActive ? _lists.BlockableAddresses : 0;
    public int BlockedRanges6 => BlockingActive ? _lists.BlockableRanges6 : 0;

    /// <summary>
    /// Les règles ne correspondent plus aux cases cochées (listes, seuil ou liste blanche changés sans droits
    /// administrateur, ou une écriture ratée). Sans règles : il y a des adresses à bloquer.
    /// </summary>
    public bool Pending => BlockingActive
        ? _settings.AppliedFirewall != Signature()
        : _lists.BlockableAddresses > 0 || _lists.BlockableRanges6 > 0;

    /// <summary>Des règles existent déjà ? Le blocage est resté actif depuis la dernière fois.</summary>
    public async Task InitializeAsync()
    {
        _ruleCount = await Task.Run(() => _firewall.CountRules());
        BlockingActive = _ruleCount > 0;
        // Version précédente sans mémoire de ce qui a été appliqué : on part de l'état actuel.
        if (BlockingActive && _settings.AppliedFirewall is null) MarkApplied();
    }

    /// <summary>Les réglages qui décident des règles du pare-feu : listes d'IP cochées, seuil, liste blanche, ports autorisés.</summary>
    private string Signature() =>
        string.Join(",", _lists.Sources.Where(s => s.Enabled).Select(s => s.Source.Id).Order(StringComparer.Ordinal))
        + $"|{_lists.MinListsToBlock}|" + string.Join(",", _settings.Whitelist.Order(StringComparer.Ordinal))
        + (AllowedPorts.IsEmpty ? "" : "|ports " + AllowedPorts.Signature); // sans ports : même signature qu'avant

    /// <summary>Les ports laissés passer en ce moment d'après les réglages (web, FTP, e-mail, personnalisés).</summary>
    public AllowedPorts AllowedPorts => AllowedPorts.FromSettings(_settings, DateTime.Now);

    /// <summary>Un réglage de ports vient de changer : le bandeau « changements en attente » se met à jour.</summary>
    public void RefreshPending() => OnPropertyChanged(nameof(Pending));

    /// <summary>Le pare-feu est maintenant en accord avec les cases cochées.</summary>
    private void MarkApplied()
    {
        _settings.AppliedFirewall = Signature();
        _save();
        OnPropertyChanged(nameof(Pending));
    }

    /// <summary>Met le pare-feu en accord avec les listes cochées, en faisant avancer l'étape en cours de la barre.</summary>
    public async Task ApplyAsync()
    {
        _progress.Step(0, "Calcul des adresses à bloquer…", indeterminate: true);
        var (database, whitelist, threshold, allowed) = (_lists.Database, _lists.Whitelist, _lists.MinListsToBlock, AllowedPorts);
        var toBlock = await Task.Run(() => database.BuildBlocklist(threshold, whitelist));
        if (toBlock.Count == 0)
        {
            if (BlockingActive) await RemoveAllAsync();
            MarkApplied();
            return;
        }

        bool finished = false; // des messages de progression peuvent arriver après la fin : on les ignore
        var progress = new Progress<(int Done, int Total)>(p =>
        {
            if (!finished) _progress.Step((double)p.Done / Math.Max(1, p.Total), $"Écriture des règles du pare-feu : {p.Done} / {p.Total}");
        });
        _ruleCount = await Task.Run(() => _firewall.Apply(toBlock, progress, allowed));
        finished = true;
        BlockingActive = true;
        MarkApplied();
        await EnableLoggingAsync();
        string ports = allowed.IsEmpty ? "" : $" Ports autorisés : {allowed.Describe()}.";
        _progress.Step(1, $"Pare-feu : {toBlock.Count:N0} plages bloquées dans {_ruleCount} règles.{ports}");
        var warnings = BlockingSafeguard.Check(toBlock, LocalDnsServers());
        _setStatus($"Pare-feu : {toBlock.Count:N0} plages bloquées dans {_ruleCount} règles.{ports}"
                   + (warnings.Count > 0 ? "  ⚠ " + warnings[0] : ""));
    }

    /// <summary>Supprime nos règles une par une, en faisant avancer l'étape en cours de la barre. Renvoie leur nombre.</summary>
    public async Task<int> RemoveAllAsync()
    {
        _progress.Step(0, "Lecture des règles du pare-feu…");
        bool finished = false;
        var progress = new Progress<(int Done, int Total)>(p =>
        {
            if (!finished) _progress.Step((double)p.Done / Math.Max(1, p.Total), $"Suppression des règles du pare-feu : {p.Done} / {p.Total}");
        });
        int removed = await Task.Run(() => _firewall.RemoveAll(progress));
        finished = true;
        _ruleCount = 0;
        BlockingActive = false;
        await RestoreLoggingAsync();
        _progress.Step(1, $"{removed} règle(s) supprimée(s) du pare-feu.");
        return removed;
    }

    /// <summary>
    /// Pour le journal des paquets bloqués : le pare-feu note les paquets qu'il refuse (pfirewall.log).
    /// Un échec n'empêche pas le blocage, il prive seulement du journal.
    /// </summary>
    private async Task EnableLoggingAsync()
    {
        if (_logging.IsEnabledByUs) return;
        _progress.Step(1, "Journal du pare-feu : enregistrement des paquets bloqués…", indeterminate: true);
        try { await Task.Run(_logging.Enable); }
        catch (InvalidOperationException ex) { _setStatus("Journal des paquets bloqués indisponible : " + ex.Message); }
        OnPropertyChanged(nameof(LoggingEnabled));
    }

    /// <summary>Le journal du pare-feu revient à son réglage d'origine, comme le reste.</summary>
    private async Task RestoreLoggingAsync()
    {
        if (!_logging.IsEnabledByUs) return;
        _progress.Step(1, "Journal du pare-feu remis comme avant…", indeterminate: true);
        try { await Task.Run(_logging.Restore); }
        catch (InvalidOperationException ex) { _setStatus("Journal du pare-feu pas encore remis : " + ex.Message); }
        OnPropertyChanged(nameof(LoggingEnabled));
    }

    /// <summary>Le pare-feu enregistre les paquets qu'il refuse (allumé par NewGenPeerBlock).</summary>
    public bool LoggingEnabled => _logging.IsEnabledByUs;

    /// <summary>Avertissements du garde-fou (DNS public coupé, trop d'Internet bloqué…), en tête du message de confirmation.</summary>
    public static string SafeguardText(IpSet toBlock)
    {
        var warnings = BlockingSafeguard.Check(toBlock, LocalDnsServers());
        return warnings.Count == 0 ? "" : "⚠ Attention :\n" + string.Concat(warnings.Select(w => $"• {w}\n")) + "\n";
    }

    /// <summary>Les serveurs DNS configurés sur les cartes réseau actives de ce PC.</summary>
    private static IEnumerable<NetAddress> LocalDnsServers()
    {
        try
        {
            return System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces()
                .Where(n => n.OperationalStatus == System.Net.NetworkInformation.OperationalStatus.Up)
                .SelectMany(n => n.GetIPProperties().DnsAddresses)
                .Select(a => NetAddress.TryParse(a.ToString(), out var parsed) ? parsed : (NetAddress?)null)
                .OfType<NetAddress>()
                .ToList();
        }
        catch (System.Net.NetworkInformation.NetworkInformationException)
        {
            return [];
        }
    }
}
