using NewGenPeerBlock.Core.Dns;
using NewGenPeerBlock.Core.Lists;

namespace NewGenPeerBlock.App.ViewModels;

/// <summary>Une ligne du gestionnaire de listes.</summary>
public sealed class SourceViewModel : ObservableObject
{
    private readonly Action<SourceViewModel> _onToggled;
    private string _rangeCount = "—";
    private string _addressCount = "—";
    private string _lastUpdated = "Jamais";
    private string _status = "";
    private bool _hasError;

    public SourceViewModel(BlocklistSource source, Action<SourceViewModel> onToggled)
    {
        Source = source;
        _onToggled = onToggled;
    }

    public BlocklistSource Source { get; }

    private static int _created;

    /// <summary>Ordre de création : pour retrouver l'ordre d'origine quand on trie les listes cochées en premier.</summary>
    public int Index { get; } = Interlocked.Increment(ref _created);
    public string Name => Source.Name;
    public string Category => Source.Category;
    public string Description => Source.Description;
    public string Url => Source.Url;

    public bool Enabled
    {
        get => Source.Enabled;
        set
        {
            if (Source.Enabled == value) return;
            Source.Enabled = value;
            OnPropertyChanged();
            _onToggled(this);
        }
    }

    /// <summary>
    /// Coche ou décoche sans rien recalculer : pour un profil, qui change des dizaines de listes
    /// d'un coup et recalcule une seule fois à la fin.
    /// </summary>
    public void SetEnabledQuietly(bool value)
    {
        if (Source.Enabled == value) return;
        Source.Enabled = value;
        OnPropertyChanged(nameof(Enabled));
    }

    public string RangeCount { get => _rangeCount; private set => Set(ref _rangeCount, value); }
    public string AddressCount { get => _addressCount; private set => Set(ref _addressCount, value); }
    public string LastUpdated { get => _lastUpdated; private set => Set(ref _lastUpdated, value); }
    public string Status { get => _status; set => Set(ref _status, value); }
    public bool HasError { get => _hasError; set => Set(ref _hasError, value); }

    public void Show(SourceSnapshot snapshot)
    {
        RangeCount = snapshot.Ranges6.Count == 0
            ? snapshot.Ranges.Count.ToString("N0")
            : $"{snapshot.Ranges.Count:N0} + {snapshot.Ranges6.Count:N0} v6";
        AddressCount = snapshot.Ranges.AddressCount.ToString("N0");
        LastUpdated = snapshot.LastUpdated?.ToString("dd/MM/yyyy HH:mm") ?? "—";
    }

    /// <summary>Pour une liste de domaines : la colonne "Entrées" compte les domaines.</summary>
    public void Show(DomainSnapshot snapshot)
    {
        RangeCount = snapshot.Domains.Count.ToString("N0");
        LastUpdated = snapshot.LastUpdated?.ToString("dd/MM/yyyy HH:mm") ?? "—";
    }
}
