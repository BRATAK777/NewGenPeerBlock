using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using NewGenPeerBlock.Core.Firewall;
using NewGenPeerBlock.Core.Settings;
using NewGenPeerBlock.Core.Startup;

namespace NewGenPeerBlock.App.ViewModels;

/// <summary>Un choix d'une liste déroulante des paramètres (« 30 jours » → 30).</summary>
public sealed record Choice(int Value, string Label);

/// <summary>Un choix d'une liste déroulante dont la valeur est un texte (identifiant enregistré dans les réglages).</summary>
public sealed record TextChoice(string Value, string Label);

/// <summary>
/// Onglet « Paramètres » : lancer l'appli au démarrage de Windows, ports autorisés, notifications,
/// historique, fréquence de mise à jour des listes, fenêtre cachée au démarrage et toujours au premier plan.
/// Chaque case est enregistrée tout de suite. La fenêtre principale écoute <see cref="ObservableObject.PropertyChanged"/>
/// pour réagir (réécrire le pare-feu quand les ports changent, nettoyer l'historique…).
///
/// Dans tous les cas, après un redémarrage il ne reste rien de la protection : la tâche de démarrage
/// (<see cref="StartupTask"/>) retire les règles du pare-feu et remet le DNS de Windows à l'ouverture de session.
/// L'option décide seulement si l'appli s'ouvre ensuite dans la barre des tâches, protection désactivée.
/// </summary>
public sealed class SettingsViewModel : ObservableObject
{
    private readonly AppSettings _settings;
    private readonly Action _save;
    private readonly Func<bool> _protectionInPlace;
    private readonly Action<string> _setStatus;
    private readonly object _syncLock = new();
    private bool _isChanging;

    public SettingsViewModel(AppSettings settings, bool isAdmin, Func<bool> protectionInPlace, Action save, Action<string> setStatus)
    {
        _settings = settings;
        _save = save;
        _protectionInPlace = protectionInPlace;
        _setStatus = setStatus;
        IsAdmin = isAdmin;
    }

    public bool IsAdmin { get; }

    // ---- Ports autorisés ----

    /// <summary>Les noms des propriétés qui changent les règles du pare-feu.</summary>
    public static readonly string[] PortProperties = [nameof(AllowWeb), nameof(AllowFtp), nameof(AllowMail), nameof(CustomAllowedPorts), nameof(WebUntil)];

    public bool AllowWeb { get => _settings.AllowWeb; set => Change(_settings.AllowWeb, value, v => _settings.AllowWeb = v); }
    public bool AllowFtp { get => _settings.AllowFtp; set => Change(_settings.AllowFtp, value, v => _settings.AllowFtp = v); }
    public bool AllowMail { get => _settings.AllowMail; set => Change(_settings.AllowMail, value, v => _settings.AllowMail = v); }

    private string? _customPortsText;
    private string? _customPortsError;

    /// <summary>Ports personnalisés (TCP et UDP). Une saisie invalide reste affichée avec son erreur, sans être appliquée.</summary>
    public string CustomAllowedPorts
    {
        get => _customPortsText ?? _settings.CustomAllowedPorts;
        set
        {
            _customPortsText = value;
            if (!AllowedPorts.TryParse(value, out var ranges, out string? error))
            {
                CustomPortsError = error;
                return;
            }
            CustomPortsError = null;
            string normalized = string.Join(", ", ranges);
            _customPortsText = null;
            if (!Change(_settings.CustomAllowedPorts, normalized, v => _settings.CustomAllowedPorts = v))
                OnPropertyChanged(); // même valeur, écrite autrement : on affiche la forme propre
        }
    }

    public string? CustomPortsError
    {
        get => _customPortsError;
        private set
        {
            if (Set(ref _customPortsError, value)) OnPropertyChanged(nameof(HasCustomPortsError));
        }
    }

    public bool HasCustomPortsError => _customPortsError is not null;

    /// <summary>Web autorisé pour quelques minutes (menu de l'icône), ou null.</summary>
    public DateTime? WebUntil
    {
        get => _settings.AllowWebUntil > DateTime.Now ? _settings.AllowWebUntil : null;
        set => Change(_settings.AllowWebUntil, value, v => _settings.AllowWebUntil = v);
    }

    /// <summary>« Ports laissés passer : TCP 80, 443 · UDP 443 », sous les cases.</summary>
    public string AllowedPortsText
    {
        get
        {
            var ports = AllowedPorts.FromSettings(_settings, DateTime.Now);
            if (ports.IsEmpty) return "Aucun port autorisé : tout est bloqué vers les adresses des listes.";
            string text = $"Laissés passer vers les adresses bloquées : {ports.Describe()}. Le reste (P2P, jeux…) reste bloqué.";
            if (WebUntil is DateTime until && !AllowWeb) text += $" Web autorisé jusqu'à {until:HH:mm}.";
            return text;
        }
    }

    // ---- Notifications ----

    public bool ShowNotifications { get => _settings.ShowNotifications; set => Change(_settings.ShowNotifications, value, v => _settings.ShowNotifications = v); }
    public bool BlinkTrayIcon { get => _settings.BlinkTrayIcon; set => Change(_settings.BlinkTrayIcon, value, v => _settings.BlinkTrayIcon = v); }

    // ---- Historique et mises à jour ----

    public IReadOnlyList<Choice> HistoryChoices { get; } =
    [
        new(7, "7 jours"), new(30, "30 jours"), new(90, "3 mois"), new(365, "1 an"), new(0, "Tout garder"),
    ];

    public int HistoryDays { get => _settings.HistoryDays; set => Change(_settings.HistoryDays, value, v => _settings.HistoryDays = v); }

    public IReadOnlyList<Choice> UpdateChoices { get; } =
    [
        new(6, "Toutes les 6 heures"), new(12, "Toutes les 12 heures"), new(24, "Tous les jours"),
        new(72, "Tous les 3 jours"), new(168, "Toutes les semaines"), new(0, "Jamais (bouton « Mettre à jour »)"),
    ];

    public int UpdateIntervalHours { get => _settings.UpdateIntervalHours; set => Change(_settings.UpdateIntervalHours, value, v => _settings.UpdateIntervalHours = v); }
    public bool UpdateAtStartup { get => _settings.UpdateAtStartup; set => Change(_settings.UpdateAtStartup, value, v => _settings.UpdateAtStartup = v); }

    // ---- Fenêtre ----

    public bool StartHidden { get => _settings.StartHidden; set => Change(_settings.StartHidden, value, v => _settings.StartHidden = v); }
    public bool AlwaysOnTop { get => _settings.AlwaysOnTop; set => Change(_settings.AlwaysOnTop, value, v => _settings.AlwaysOnTop = v); }

    /// <summary>Enregistre un réglage s'il change, et prévient l'interface. Les réglages de ports mettent aussi à jour le texte des ports.</summary>
    private bool Change<T>(T current, T value, Action<T> assign, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(current, value)) return false;
        assign(value);
        _save();
        OnPropertyChanged(name);
        if (PortProperties.Contains(name)) OnPropertyChanged(nameof(AllowedPortsText));
        return true;
    }

    /// <summary>Case « Lancer NewGenPeerBlock au démarrage de Windows ».</summary>
    public bool StartWithWindows
    {
        get => _settings.StartWithWindows;
        set
        {
            if (value == _settings.StartWithWindows || _isChanging) return;
            _settings.StartWithWindows = value;
            _save();
            OnPropertyChanged();
            _ = ApplyStartupChoiceAsync(value);
        }
    }

    /// <summary>Une demande d'administrateur est en cours : la case est grisée en attendant.</summary>
    public bool IsChanging
    {
        get => _isChanging;
        private set
        {
            if (Set(ref _isChanging, value)) OnPropertyChanged(nameof(CanChange));
        }
    }

    public bool CanChange => !IsChanging;

    /// <summary>
    /// Crée ou supprime la tâche. En administrateur, directement ; sinon une petite copie de l'appli
    /// s'en charge en administrateur (une demande de Windows), et l'appli principale reste ouverte.
    /// Demande refusée : la case revient comme avant.
    /// </summary>
    private async Task ApplyStartupChoiceAsync(bool value)
    {
        IsChanging = true;
        try
        {
            bool ok;
            if (IsAdmin)
            {
                bool protection = _protectionInPlace();
                ok = await Task.Run(() => TrySync(value, protection));
            }
            else
            {
                ok = await RunElevatedHelperAsync();
            }

            if (ok)
            {
                _setStatus(value
                    ? "NewGenPeerBlock se lancera au démarrage de Windows, dans la barre des tâches, protection désactivée."
                    : "NewGenPeerBlock ne se lancera plus au démarrage de Windows.");
                return;
            }
            _settings.StartWithWindows = !value; // refusé ou raté : on revient en arrière
            _save();
            OnPropertyChanged(nameof(StartWithWindows));
        }
        finally
        {
            IsChanging = false;
        }
    }

    /// <summary>
    /// La protection vient de changer (en administrateur) : la tâche suit. Elle reste tant qu'une protection
    /// est en place, pour la retirer au prochain démarrage, même si l'appli a été quittée.
    /// </summary>
    public void SyncStartupTask()
    {
        if (!IsAdmin) return;
        bool startWithWindows = _settings.StartWithWindows, protection = _protectionInPlace();
        _ = Task.Run(() =>
        {
            if (!TrySync(startWithWindows, protection, out string? error))
                System.Windows.Application.Current?.Dispatcher.BeginInvoke(() => _setStatus("Tâche de démarrage : " + error));
        });
    }

    private bool TrySync(bool startWithWindows, bool protection) => TrySync(startWithWindows, protection, out _);

    private bool TrySync(bool startWithWindows, bool protection, out string? error)
    {
        lock (_syncLock)
        {
            try
            {
                StartupTask.Sync(startWithWindows, protection, Environment.ProcessPath!, App.CurrentUser());
                error = null;
                return true;
            }
            catch (InvalidOperationException ex)
            {
                error = ex.Message;
                return false;
            }
        }
    }

    private async Task<bool> RunElevatedHelperAsync()
    {
        try
        {
            using var process = Process.Start(new ProcessStartInfo(Environment.ProcessPath!)
            {
                UseShellExecute = true,
                Verb = "runas",
                Arguments = App.ConfigureStartupArg,
            });
            if (process is null) return false;
            await process.WaitForExitAsync();
            if (process.ExitCode == 0) return true;
            _setStatus("La tâche de démarrage n'a pas pu être modifiée.");
            return false;
        }
        catch (Win32Exception)
        {
            _setStatus("Demande d'administrateur refusée : l'option n'a pas changé.");
            return false;
        }
    }
}
