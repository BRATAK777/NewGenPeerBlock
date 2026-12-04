using System.Collections;
using System.ComponentModel;
using System.Windows.Data;
using NewGenPeerBlock.Core.Lists;

namespace NewGenPeerBlock.App.ViewModels;

/// <summary>
/// Les profils de l'onglet « Listes » (Sécurité, P2P, Anti-pub…), comme l'assistant de PeerBlock :
/// choisir un profil coche ses listes pour les montrer (aperçu), « Appliquer » les active, « Annuler » revient.
/// </summary>
public sealed class ProfilesViewModel : ObservableObject
{
    private readonly Func<List<SourceViewModel>> _allLists;
    private readonly IEnumerable _ipSources;
    private readonly Action _onPreviewChanged;
    private ListPreset? _selectedPreset;
    private string _currentPresetText = "";

    /// <summary>Cases cochées avant l'aperçu d'un profil, pour pouvoir l'annuler (null : pas d'aperçu en cours).</summary>
    private Dictionary<SourceViewModel, bool>? _beforePreview;

    /// <param name="allLists">Toutes les listes, IP et domaines.</param>
    /// <param name="ipSources">Les listes d'IP affichées, rangées cochées en tête pendant l'aperçu.</param>
    /// <param name="onPreviewChanged">Début ou fin d'aperçu (le bandeau « Appliquer les changements » attend la fin).</param>
    /// <param name="apply">« Appliquer » : confirmation puis activation du profil.</param>
    public ProfilesViewModel(Func<List<SourceViewModel>> allLists, IEnumerable ipSources, Action onPreviewChanged,
                             Func<bool> isBusy, Func<ListPreset, Task> apply, Action<Exception> showError)
    {
        _allLists = allLists;
        _ipSources = ipSources;
        _onPreviewChanged = onPreviewChanged;
        ApplyPresetCommand = new RelayCommand(() => SelectedPreset is { } p ? apply(p) : Task.CompletedTask,
            () => !isBusy() && SelectedPreset is not null, showError);
        CancelPreviewCommand = new RelayCommand(CancelPreview, () => IsPreviewing);
        UpdateCurrentPreset();
        // Le profil en place est déjà sélectionné dans la liste déroulante (sans aperçu : rien ne change).
        _selectedPreset = CurrentPreset();
    }

    public IReadOnlyList<ListPreset> Presets => ListPresets.All;

    public RelayCommand ApplyPresetCommand { get; }
    public RelayCommand CancelPreviewCommand { get; }

    /// <summary>Choisir un profil coche aussitôt ses listes (aperçu) : on voit ce qu'il prend avant d'appliquer.</summary>
    public ListPreset? SelectedPreset
    {
        get => _selectedPreset;
        set
        {
            if (!Set(ref _selectedPreset, value)) return;
            OnPropertyChanged(nameof(SelectedPresetDescription));
            if (value is not null) Preview(value);
            System.Windows.Input.CommandManager.InvalidateRequerySuggested(); // active « Appliquer » tout de suite
        }
    }

    public bool IsPreviewing => _beforePreview is not null;

    public string SelectedPresetDescription => SelectedPreset?.Description ?? "Choisis un profil pour cocher d'un coup les listes qui vont ensemble.";

    /// <summary>« Profil actuel : Sécurité », ou « Personnalisé » dès qu'une case a été changée à la main.</summary>
    public string CurrentPresetText { get => _currentPresetText; private set => Set(ref _currentPresetText, value); }

    /// <summary>Le profil qui correspond exactement aux cases cochées, s'il y en a un.</summary>
    public ListPreset? CurrentPreset() => ListPresets.All.FirstOrDefault(p => p.Matches(_allLists().Select(s => s.Source)));

    public void UpdateCurrentPreset() => CurrentPresetText = "Profil actuel : " + (CurrentPreset()?.Name ?? "personnalisé");

    /// <summary>
    /// Aperçu : coche les listes du profil (IP et domaines) sans rien télécharger, enregistrer ni bloquer,
    /// et range les listes cochées en tête. « Appliquer » valide, « Annuler » remet les cases d'avant.
    /// </summary>
    private void Preview(ListPreset preset)
    {
        var all = _allLists();
        _beforePreview ??= all.ToDictionary(vm => vm, vm => vm.Enabled);
        foreach (var vm in all) vm.SetEnabledQuietly(preset.Includes(vm.Source));
        SortCheckedFirst(true);
        CurrentPresetText = $"Aperçu : {all.Count(vm => vm.Enabled)} liste(s) cochée(s), pas encore appliqué";
        OnPropertyChanged(nameof(IsPreviewing));
        _onPreviewChanged();
    }

    private void CancelPreview()
    {
        if (_beforePreview is null) return;
        foreach (var (vm, enabled) in _beforePreview) vm.SetEnabledQuietly(enabled);
        EndPreview();
        _selectedPreset = CurrentPreset();
        OnPropertyChanged(nameof(SelectedPreset));
        OnPropertyChanged(nameof(SelectedPresetDescription));
        UpdateCurrentPreset();
    }

    /// <summary>Fin de l'aperçu : les cases cochées deviennent l'état normal (profil appliqué ou case changée à la main).</summary>
    public void EndPreview()
    {
        if (_beforePreview is null) return;
        _beforePreview = null;
        SortCheckedFirst(false);
        OnPropertyChanged(nameof(IsPreviewing));
        _onPreviewChanged();
    }

    private void SortCheckedFirst(bool on)
    {
        var view = CollectionViewSource.GetDefaultView(_ipSources);
        view.SortDescriptions.Clear();
        if (on)
        {
            view.SortDescriptions.Add(new SortDescription(nameof(SourceViewModel.Enabled), ListSortDirection.Descending));
            view.SortDescriptions.Add(new SortDescription(nameof(SourceViewModel.Index), ListSortDirection.Ascending));
        }
        view.Refresh();
    }
}
