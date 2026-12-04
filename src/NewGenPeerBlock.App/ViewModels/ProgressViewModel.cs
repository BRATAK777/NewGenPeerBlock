namespace NewGenPeerBlock.App.ViewModels;

/// <summary>
/// La barre de chargement en bas de la fenêtre, la même pour tout ce qui prend du temps :
/// téléchargement des listes, pare-feu, fichier hosts, profils, « Tout désactiver ».
///
/// Une opération (<see cref="RunAsync"/>) se découpe en étapes (<see cref="Phase"/>) qui avancent
/// chacune dans leur part de la barre (<see cref="Step"/>). Une opération lancée pendant une autre
/// (ex. le téléchargement des listes pendant l'application d'un profil) s'inscrit dans l'étape en
/// cours au lieu de recommencer la barre à zéro.
/// </summary>
public sealed class ProgressViewModel : ObservableObject
{
    private static readonly TimeSpan HideDelay = TimeSpan.FromSeconds(4);

    private readonly Stack<(double Lo, double Hi)> _levels = new();
    private (double Lo, double Hi) _phase = (0, 100);
    private bool _isVisible;
    private bool _isIndeterminate;
    private bool _hasFailed;
    private double _value;
    private string _title = "";
    private string _text = "";
    private int _run; // pour ne pas cacher une nouvelle opération lancée pendant le délai de fin

    public bool IsVisible { get => _isVisible; private set => Set(ref _isVisible, value); }

    /// <summary>Barre animée sans pourcentage : pour une étape dont on ne connaît pas la durée (écriture du hosts).</summary>
    public bool IsIndeterminate { get => _isIndeterminate; private set => Set(ref _isIndeterminate, value); }

    public bool HasFailed { get => _hasFailed; private set => Set(ref _hasFailed, value); }

    /// <summary>De 0 à 100.</summary>
    public double Value { get => _value; private set => Set(ref _value, value); }

    /// <summary>Ce qu'on fait en tout (ex. « Application du profil « P2P » »).</summary>
    public string Title { get => _title; private set => Set(ref _title, value); }

    /// <summary>L'étape en cours (ex. « Écriture des règles du pare-feu : 40 / 120 »).</summary>
    public string Text { get => _text; private set => Set(ref _text, value); }

    public bool IsRunning => _levels.Count > 0;

    /// <summary>
    /// Lance une opération avec la barre. <paramref name="result"/> donne le texte de fin et dit si c'est un échec.
    /// Appelée pendant une autre opération, elle avance seulement dans l'étape en cours.
    /// </summary>
    public async Task RunAsync(string title, Func<Task> body, Func<(string Text, bool Failed)>? result = null)
    {
        bool top = _levels.Count == 0;
        var saved = _phase;
        if (top)
        {
            _run++;
            _phase = (0, 100);
            HasFailed = false;
            Value = 0;
            Title = title;
            Text = "";
            IsIndeterminate = false;
            IsVisible = true;
        }
        _levels.Push(_phase);
        try
        {
            await body();
        }
        catch (Exception ex)
        {
            _levels.Pop();
            _phase = saved;
            if (top) Finish("Échec : " + ex.Message, failed: true);
            throw;
        }
        _levels.Pop();
        _phase = saved;
        if (top)
        {
            var (text, failed) = result?.Invoke() ?? ("Terminé.", false);
            Finish(text, failed);
        }
    }

    /// <summary>L'étape suivante occupe la part <paramref name="from"/>–<paramref name="to"/> % de l'opération en cours.</summary>
    public void Phase(double from, double to)
    {
        var (lo, hi) = _levels.Count > 0 ? _levels.Peek() : (0d, 100d);
        _phase = (lo + (hi - lo) * from / 100, lo + (hi - lo) * to / 100);
        Value = Math.Max(Value, _phase.Lo);
    }

    /// <summary>Avance dans l'étape en cours : <paramref name="fraction"/> de 0 à 1.</summary>
    public void Step(double fraction, string text, bool indeterminate = false)
    {
        if (!IsRunning) return;
        Value = Math.Max(Value, _phase.Lo + (_phase.Hi - _phase.Lo) * Math.Clamp(fraction, 0, 1));
        Text = text;
        IsIndeterminate = indeterminate;
    }

    private async void Finish(string text, bool failed)
    {
        int run = _run;
        HasFailed = failed;
        IsIndeterminate = false;
        Value = 100;
        Text = text;
        await Task.Delay(failed ? HideDelay * 3 : HideDelay);
        if (run == _run && !IsRunning) IsVisible = false;
    }
}
