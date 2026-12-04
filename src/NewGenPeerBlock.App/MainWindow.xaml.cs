using System.ComponentModel;
using System.Windows;
using System.Windows.Media.Imaging;
using NewGenPeerBlock.App.ViewModels;

namespace NewGenPeerBlock.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel = new();
    private readonly TrayIcon _tray = new();
    private bool _backgroundHintShown;
    private bool? _themeActive;

    public MainWindow()
    {
        InitializeComponent();
        DataContext = _viewModel;

        // Icône de la barre des tâches
        _tray.OpenRequested += ShowFromTray;
        _tray.ToggleWindowRequested += () =>
        {
            if (IsVisible && WindowState != WindowState.Minimized) HideToTray(); else ShowFromTray();
        };
        _tray.ProtectionRequested += on =>
        {
            // « Protection activée » quand elle l'est déjà : rien à faire. Sinon, le même bouton que dans la fenêtre
            // (avec sa confirmation).
            if (on != _viewModel.ProtectionActive && _viewModel.ToggleBlockingCommand.CanExecute(null))
                _viewModel.ToggleBlockingCommand.Execute(null);
        };
        _tray.AllowWebToggled += _viewModel.ToggleAllowWeb;
        _tray.AllowWebForRequested += _viewModel.AllowWebFor;
        _tray.AlwaysOnTopToggled += () => _viewModel.Settings.AlwaysOnTop = !_viewModel.Settings.AlwaysOnTop;
        _tray.UpdateListsRequested += () => _viewModel.UpdateListsCommand.Execute(null);
        _tray.QuitRequested += App.Quit;
        _tray.MenuState = () => new TrayMenuState(
            WindowVisible: IsVisible && WindowState != WindowState.Minimized,
            ProtectionActive: _viewModel.ProtectionActive,
            CanAct: _viewModel.CanAct,
            AllowWeb: _viewModel.Settings.AllowWeb,
            WebUntil: _viewModel.Settings.WebUntil,
            AlwaysOnTop: _viewModel.Settings.AlwaysOnTop);

        // Notifications (réglables dans Paramètres)
        _viewModel.Monitoring.DetectionRaised += detection =>
        {
            // Pas de notification si la fenêtre est déjà au premier plan : la ligne rouge suffit.
            if (!IsActive && _viewModel.Settings.ShowNotifications) _tray.NotifyDetection(detection);
        };
        _viewModel.Packets.PacketsBlocked += packets =>
        {
            if (_viewModel.Settings.BlinkTrayIcon) _tray.Blink();
            if (!IsActive && _viewModel.Settings.ShowNotifications) _tray.NotifyBlocked(packets);
        };
        _viewModel.NoticeRaised += _tray.ShowInfo;
        _viewModel.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(MainViewModel.TrayStatus)) _tray.SetStatus(_viewModel.TrayStatus);
            if (e.PropertyName == nameof(MainViewModel.ProtectionActive)) ShowProtectionState();
        };

        Closing += OnClosing;
        SourceInitialized += (_, _) => Theme.TintTitleBar(this); // barre de titre sombre, aux couleurs du thème
        // Quitter (même fenêtre jamais affichée, au démarrage de Windows) : l'icône près de l'horloge disparaît.
        Application.Current.Exit += (_, _) =>
        {
            _tray.Dispose();
            _viewModel.Dispose();
        };
    }

    /// <summary>
    /// Affiche la fenêtre (ou reste dans la barre des tâches au démarrage de Windows), puis charge les listes
    /// et lance la surveillance. <paramref name="notice"/> : message à montrer en notification.
    /// </summary>
    public async Task StartAsync(bool hidden, string? notice, string title = "NewGenPeerBlock a démarré avec Windows")
    {
        _tray.SetStatus(_viewModel.TrayStatus);
        ShowProtectionState();
        if (hidden)
        {
            _backgroundHintShown = true;
            _tray.ShowInfo(title, notice ?? "Protection désactivée.");
        }
        else
        {
            Show();
        }
        await _viewModel.InitializeAsync();
    }

    /// <summary>La croix cache la fenêtre au lieu de quitter, comme PeerBlock.</summary>
    private void OnClosing(object? sender, CancelEventArgs e)
    {
        if (App.IsExiting) return;

        e.Cancel = true;
        HideToTray();
    }

    /// <summary>Cache la fenêtre : l'appli continue dans la barre des tâches (dit une seule fois).</summary>
    private void HideToTray()
    {
        Hide();
        if (!_backgroundHintShown)
        {
            _backgroundHintShown = true;
            _tray.ShowInfo("NewGenPeerBlock tourne en arrière-plan",
                "La surveillance continue. Clic droit sur l'icône tesseract → Quitter pour fermer.");
        }
    }

    private void ShowFromTray()
    {
        _viewModel.SelectedTab = 0;
        Show();
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        Activate();
    }

    /// <summary>Bleu si la protection est activée, rouge sinon : thème de la fenêtre, icône de la fenêtre et de l'horloge.</summary>
    private void ShowProtectionState()
    {
        bool active = _viewModel.ProtectionActive;
        // Toute l'interface passe au bleu ou au rouge (en fondu, sauf la toute première fois).
        if (active != _themeActive)
        {
            Theme.Apply(active, animate: _themeActive is not null);
            _themeActive = active;
        }
        _tray.SetActive(active);
        Icon = BitmapFrame.Create(new Uri(
            $"pack://application:,,,/Assets/{(active ? "tesseract.ico" : "tesseract-off.ico")}"));
    }
}
