using System.Collections.ObjectModel;
using System.IO;
using NewGenPeerBlock.Core.Firewall;
using NewGenPeerBlock.Core.Settings;

namespace NewGenPeerBlock.App.ViewModels;

/// <summary>Un programme de l'onglet « Programmes » : ses réglages, modifiables sur place, et son état maintenant.</summary>
public sealed class ProgramRowViewModel : ObservableObject
{
    private readonly Action _changed;
    private bool _blockedNow;

    public ProgramRowViewModel(ProgramBlockSetting setting, Action changed)
    {
        Setting = setting;
        _changed = changed;
    }

    public ProgramBlockSetting Setting { get; }
    public string Name => Setting.Name;
    public string Path => Setting.Path;
    public bool FileMissing => !File.Exists(Setting.Path);

    public static IReadOnlyList<TextChoice> ModeChoices { get; } = [new("always", "Toujours"), new("schedule", "Pendant une plage horaire")];

    public static IReadOnlyList<TextChoice> DayChoices { get; } =
        [new(nameof(ScheduleDays.Every), "tous les jours"), new(nameof(ScheduleDays.Weekdays), "du lundi au vendredi"), new(nameof(ScheduleDays.Weekend), "le week-end")];

    public bool Enabled { get => Setting.Enabled; set => Change(() => Setting.Enabled = value, Setting.Enabled != value); }

    public string Mode
    {
        get => Setting.Scheduled ? "schedule" : "always";
        set => Change(() => Setting.Scheduled = value == "schedule", value is not null && Mode != value, nameof(IsScheduled));
    }

    public bool IsScheduled => Setting.Scheduled;

    public string From { get => Setting.From; set => Change(() => Setting.From = ProgramSchedule.Normalize(value ?? ""), Setting.From != value); }
    public string To { get => Setting.To; set => Change(() => Setting.To = ProgramSchedule.Normalize(value ?? ""), Setting.To != value); }

    public string Days
    {
        get => Setting.Days.ToString();
        set
        {
            if (Enum.TryParse(value, out ScheduleDays days)) Change(() => Setting.Days = days, Setting.Days != days);
        }
    }

    public bool IsValid => ProgramSchedule.IsValid(Setting);

    public bool BlockedNow { get => _blockedNow; private set => Set(ref _blockedNow, value); }

    /// <summary>« Bloqué en ce moment », « Autorisé en ce moment (hors plage) »…</summary>
    public string StateText { get; private set; } = "";

    /// <summary>Recalcule l'état pour l'heure qu'il est (appelé à chaque tic de l'horloge).</summary>
    public void Refresh(DateTime now, bool protectionActive, bool isAdmin)
    {
        BlockedNow = protectionActive && isAdmin && ProgramSchedule.IsBlocked(Setting, now);
        StateText =
            !IsValid ? "Heures illisibles : écris par exemple 22:00 et 07:00."
            : !Setting.Enabled ? "Désactivé : le programme a Internet."
            : !protectionActive ? "En attente : bloqué quand la protection est activée."
            : !isAdmin ? "Il faut les droits administrateur pour le bloquer."
            : BlockedNow ? "Bloqué en ce moment."
            : "Autorisé en ce moment (hors de la plage horaire).";
        OnPropertyChanged(nameof(StateText));
        OnPropertyChanged(nameof(IsValid));
    }

    private void Change(Action apply, bool differs, string? alsoChanged = null, [System.Runtime.CompilerServices.CallerMemberName] string? name = null)
    {
        if (!differs) return;
        apply();
        OnPropertyChanged(name);
        if (alsoChanged is not null) OnPropertyChanged(alsoChanged);
        _changed();
    }
}

/// <summary>
/// Onglet « Programmes » : priver un programme d'Internet, toujours ou pendant une plage horaire (un jeu le soir
/// en semaine, un logiciel qui envoie des statistiques…). Deux règles du pare-feu par programme (sortant, entrant),
/// sur le chemin de l'exécutable. Comme le reste, elles suivent « Activer la protection » et disparaissent au
/// redémarrage. L'horloge de l'appli les pose et les retire au fil des plages horaires.
/// </summary>
public sealed class ProgramsViewModel : ObservableObject
{
    private readonly AppSettings _settings;
    private readonly bool _isAdmin;
    private readonly Func<bool> _protectionActive;
    private readonly Action _save;
    private readonly Action<string> _setStatus;
    private readonly ProgramFirewall _firewall = new();
    private string? _appliedSignature;
    private bool _syncing;
    private ProgramRowViewModel? _selected;

    public ProgramsViewModel(AppSettings settings, bool isAdmin, Func<bool> protectionActive, Action save, Action<string> setStatus, Action<Exception> showError)
    {
        _settings = settings;
        _isAdmin = isAdmin;
        _protectionActive = protectionActive;
        _save = save;
        _setStatus = setStatus;
        foreach (var s in settings.BlockedPrograms) Rows.Add(new ProgramRowViewModel(s, OnRowChanged));
        AddCommand = new RelayCommand(AddAsync, null, showError);
        RemoveCommand = new RelayCommand<ProgramRowViewModel>(row => RemoveAsync(row!), row => row is not null, showError);
        Refresh();
    }

    public ObservableCollection<ProgramRowViewModel> Rows { get; } = [];
    public bool HasNoRows => Rows.Count == 0;
    public RelayCommand AddCommand { get; }
    public RelayCommand<ProgramRowViewModel> RemoveCommand { get; }
    public ProgramRowViewModel? Selected { get => _selected; set => Set(ref _selected, value); }

    public int BlockedNowCount => Rows.Count(r => r.BlockedNow);

    public string Summary => Rows.Count == 0 ? "Aucun programme bloqué"
        : $"{Rows.Count} programme(s) · {BlockedNowCount} bloqué(s) en ce moment" + (_protectionActive() ? "" : " (protection désactivée)");

    /// <summary>
    /// Met le pare-feu d'accord avec l'heure qu'il est et la protection. Ne touche au pare-feu que si quelque chose
    /// a changé (appelé toutes les 20 secondes). <paramref name="force"/> : réécrire quand même.
    /// </summary>
    public async Task SyncAsync(bool force = false)
    {
        Refresh();
        if (!_isAdmin || _syncing) return;
        var blocked = Rows.Where(r => r.BlockedNow).Select(r => r.Setting).ToList();
        string signature = string.Join('|', blocked.Select(s => s.Id + s.Path));
        if (!force && signature == _appliedSignature) return;
        _syncing = true;
        try
        {
            int count = await Task.Run(() => _firewall.Sync(blocked));
            bool first = _appliedSignature is null;
            _appliedSignature = signature;
            if (!first || count > 0) _setStatus(count == 0 ? "Plus aucun programme bloqué." : $"{count} programme(s) privé(s) d'Internet en ce moment.");
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Runtime.InteropServices.COMException or UnauthorizedAccessException)
        {
            _setStatus("Programmes : impossible de modifier le pare-feu (" + ex.Message + ").");
        }
        finally
        {
            _syncing = false;
        }
    }

    private void Refresh()
    {
        var now = DateTime.Now;
        bool active = _protectionActive();
        foreach (var row in Rows) row.Refresh(now, active, _isAdmin);
        OnPropertyChanged(nameof(BlockedNowCount));
        OnPropertyChanged(nameof(Summary));
        OnPropertyChanged(nameof(HasNoRows));
    }

    private async Task AddAsync()
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "Choisir le programme à priver d'Internet",
            Filter = "Programmes (*.exe)|*.exe",
            InitialDirectory = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
        };
        if (dialog.ShowDialog() != true) return;
        if (_settings.BlockedPrograms.Any(p => string.Equals(p.Path, dialog.FileName, StringComparison.OrdinalIgnoreCase)))
        {
            _setStatus($"{Path.GetFileName(dialog.FileName)} est déjà dans la liste.");
            return;
        }
        var setting = new ProgramBlockSetting { Path = dialog.FileName };
        _settings.BlockedPrograms.Add(setting);
        _save();
        var row = new ProgramRowViewModel(setting, OnRowChanged);
        Rows.Add(row);
        Selected = row;
        await SyncAsync();
    }

    private async Task RemoveAsync(ProgramRowViewModel row)
    {
        _settings.BlockedPrograms.Remove(row.Setting);
        _save();
        Rows.Remove(row);
        await SyncAsync();
    }

    private async void OnRowChanged()
    {
        _save();
        await SyncAsync();
    }
}
