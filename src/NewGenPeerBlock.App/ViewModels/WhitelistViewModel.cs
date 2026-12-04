using System.Collections.ObjectModel;
using System.Windows;
using NewGenPeerBlock.Core.Monitoring;
using NewGenPeerBlock.Core.Net;
using NewGenPeerBlock.Core.Settings;

namespace NewGenPeerBlock.App.ViewModels;

/// <summary>
/// Onglet « Liste blanche » : les adresses IP que l'utilisateur ne veut jamais bloquer,
/// et les réseaux réservés toujours exclus d'office.
/// </summary>
public sealed class WhitelistViewModel : ObservableObject
{
    private readonly AppSettings _settings;
    private readonly Func<Task> _onChanged;
    private string _newWhitelistEntry = "";
    private string? _selectedWhitelistEntry;

    /// <param name="isBusy">Une opération est en cours : les boutons attendent.</param>
    /// <param name="onChanged">Après un ajout ou un retrait : base recalculée et pare-feu mis à jour.</param>
    public WhitelistViewModel(AppSettings settings, Func<bool> isBusy, Func<Task> onChanged, Action<Exception> showError)
    {
        _settings = settings;
        _onChanged = onChanged;
        foreach (var entry in settings.Whitelist) WhitelistEntries.Add(entry);
        AddWhitelistCommand = new RelayCommand(AddAsync, () => !isBusy(), showError);
        RemoveWhitelistCommand = new RelayCommand(RemoveAsync, () => !isBusy() && SelectedWhitelistEntry is not null, showError);
        AddRowCommand = new RelayCommand<object>(AddRowAsync, row => !isBusy() && AddressOf(row) is not null, showError);
        CopyRowCommand = new RelayCommand<object>(CopyRow, row => AddressOf(row) is not null);
        CheckAbuseIpdbCommand = OnlineCheck("https://www.abuseipdb.com/check/{0}");
        CheckVirusTotalCommand = OnlineCheck("https://www.virustotal.com/gui/ip-address/{0}");
        CheckShodanCommand = OnlineCheck("https://www.shodan.io/host/{0}");
    }

    public ObservableCollection<string> WhitelistEntries { get; } = [];

    public IReadOnlyList<string> ReservedNetworks { get; } =
        Core.Lists.Whitelist.ReservedNetworks.Select(n => $"{n.Cidr}  ({n.Label})").ToList();

    public RelayCommand AddWhitelistCommand { get; }
    public RelayCommand RemoveWhitelistCommand { get; }

    /// <summary>Clic droit sur une ligne (Alertes, Connexions, Paquets bloqués) : son adresse distante ne sera plus bloquée.</summary>
    public RelayCommand<object> AddRowCommand { get; }

    /// <summary>Clic droit : copier l'adresse distante.</summary>
    public RelayCommand<object> CopyRowCommand { get; }

    // ---- Clic droit → « Vérifier l'adresse en ligne » ----
    // La page publique du service s'ouvre dans le navigateur : pas de compte ni de clé API. En démo, une adresse bloquée
    // par Feodo y apparaît signalée comme serveur de botnet ; une adresse de level1 se révèle souvent chez Amazon ou Google.

    /// <summary>AbuseIPDB : les signalements d'abus envoyés par d'autres administrateurs (scans, attaques, spam).</summary>
    public RelayCommand<object> CheckAbuseIpdbCommand { get; }

    /// <summary>VirusTotal : l'avis de dizaines de moteurs antivirus et de listes de réputation.</summary>
    public RelayCommand<object> CheckVirusTotalCommand { get; }

    /// <summary>Shodan : les ports et services ouverts que la machine expose sur Internet.</summary>
    public RelayCommand<object> CheckShodanCommand { get; }

    private RelayCommand<object> OnlineCheck(string urlFormat) => new(row =>
    {
        if (AddressOf(row) is var (address, _))
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(
                string.Format(urlFormat, Uri.EscapeDataString(address))) { UseShellExecute = true });
        return Task.CompletedTask;
    }, row => AddressOf(row) is not null);

    public string NewWhitelistEntry { get => _newWhitelistEntry; set => Set(ref _newWhitelistEntry, value); }
    public string? SelectedWhitelistEntry { get => _selectedWhitelistEntry; set => Set(ref _selectedWhitelistEntry, value); }

    private async Task AddAsync()
    {
        string entry = NewWhitelistEntry.Trim();
        if (!IpSet.TryParseEntry(entry, out _, out _, out _))
        {
            MessageBox.Show("Format attendu : 1.2.3.4, 1.2.3.0/24, 1.2.3.0-1.2.3.255 ou en IPv6 2001:db8::/32", "Liste blanche");
            return;
        }
        if (_settings.Whitelist.Contains(entry)) return;

        _settings.Whitelist.Add(entry);
        WhitelistEntries.Add(entry);
        NewWhitelistEntry = "";
        await _onChanged();
    }

    /// <summary>L'adresse distante et les listes d'une ligne de tableau, quel que soit l'onglet.</summary>
    private static (string Address, string Lists)? AddressOf(object? row) => row switch
    {
        BlockedPacketRow p => (p.RemoteIp, p.Lists),
        ConnectionViewModel c => (c.RemoteIp, c.Lists),
        Detection d when d.RemoteIp.Length > 0 => (d.RemoteIp, d.Lists),
        _ => null,
    };

    private async Task AddRowAsync(object? row)
    {
        if (AddressOf(row) is not var (address, lists)) return;
        if (_settings.Whitelist.Contains(address))
        {
            MessageBox.Show($"{address} est déjà dans ta liste blanche.", "Liste blanche");
            return;
        }
        if (Core.Lists.Whitelist.Reserved.Contains(NetAddress.TryParse(address, out var ip) ? ip : default))
        {
            MessageBox.Show($"{address} fait partie des réseaux toujours autorisés : elle n'est jamais bloquée.", "Liste blanche");
            return;
        }
        var answer = MessageBox.Show(
            $"Ajouter {address} à la liste blanche ?\n\n" +
            (lists.Length > 0 ? $"Elle est dans : {lists}\n\n" : "") +
            "Elle ne sera plus jamais bloquée ni signalée, même si une liste la contient. " +
            "Si la protection est activée, le pare-feu est mis à jour tout de suite.\n\n" +
            "Seule cette adresse est autorisée, pas toute la plage : retire-la dans l'onglet « Liste blanche » si tu changes d'avis.",
            "Liste blanche", MessageBoxButton.OKCancel, MessageBoxImage.Question);
        if (answer != MessageBoxResult.OK) return;

        _settings.Whitelist.Add(address);
        WhitelistEntries.Add(address);
        await _onChanged();
    }

    private static void CopyRow(object? row)
    {
        if (AddressOf(row) is var (address, _)) Clipboard.SetText(address);
    }

    private async Task RemoveAsync()
    {
        if (SelectedWhitelistEntry is not string entry) return;
        _settings.Whitelist.Remove(entry);
        WhitelistEntries.Remove(entry);
        await _onChanged();
    }
}
