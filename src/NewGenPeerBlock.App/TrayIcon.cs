using System.Windows;
using NewGenPeerBlock.App.ViewModels;
using NewGenPeerBlock.Core.Monitoring;
using Drawing = System.Drawing;
using Forms = System.Windows.Forms;

namespace NewGenPeerBlock.App;

/// <summary>Ce que le menu de l'icône doit montrer au moment où il s'ouvre.</summary>
/// <param name="WindowVisible">La fenêtre est affichée : le premier choix devient « Cacher ».</param>
/// <param name="CanAct">Rien n'est en cours (téléchargement, écriture des règles) : les actions sont possibles.</param>
/// <param name="WebUntil">Web autorisé pour quelques minutes, jusqu'à cette heure.</param>
public sealed record TrayMenuState(bool WindowVisible, bool ProtectionActive, bool CanAct, bool AllowWeb, DateTime? WebUntil, bool AlwaysOnTop);

/// <summary>
/// L'icône tesseract près de l'horloge, comme celle de PeerBlock :
/// bleue quand la protection est activée, rouge sinon ; clic pour ouvrir, clic droit pour le menu,
/// notification Windows (une toutes les 15 s au plus) et clignotement quand un paquet est bloqué.
/// WPF n'a pas d'icône de barre des tâches : on utilise NotifyIcon de WinForms.
/// </summary>
public sealed class TrayIcon : IDisposable
{
    /// <summary>Pas plus d'une notification toutes les 15 s, pour ne pas spammer.</summary>
    private static readonly TimeSpan NotificationCooldown = TimeSpan.FromSeconds(15);

    /// <summary>Un clignotement : 6 changements d'image de 350 ms, environ 2 secondes.</summary>
    private const int BlinkSteps = 6;

    private readonly Forms.NotifyIcon _notifyIcon;
    private readonly Drawing.Icon _onIcon;
    private readonly Drawing.Icon _offIcon;
    private readonly Drawing.Icon _onDimIcon;
    private readonly Drawing.Icon _offDimIcon;
    private readonly Forms.Timer _blinkTimer = new() { Interval = 350 };
    private readonly Forms.ContextMenuStrip _menu;
    private readonly TrayMenuRenderer _renderer;
    private readonly Drawing.Image _onLogo, _offLogo;
    private readonly float _scale;
    private readonly Forms.ToolStripMenuItem _header, _showHide, _enabled, _disabled, _allowWeb, _web15, _web60, _webCancel, _topmost, _update;
    private DateTime _lastNotification = DateTime.MinValue;
    private int _silenced;
    private int _blinkLeft;
    private bool _active;

    public event Action? OpenRequested;
    public event Action? ToggleWindowRequested;
    public event Action<bool>? ProtectionRequested;
    public event Action? AllowWebToggled;
    /// <summary>« Autoriser le web 15 min » (15), « 60 min » (60) ; 0 : annuler l'autorisation temporaire.</summary>
    public event Action<int>? AllowWebForRequested;
    public event Action? AlwaysOnTopToggled;
    public event Action? UpdateListsRequested;
    public event Action? QuitRequested;

    /// <summary>Demandé à chaque ouverture du menu, pour cocher et griser les bons choix.</summary>
    public Func<TrayMenuState>? MenuState { get; set; }

    public TrayIcon()
    {
        _onIcon = LoadIcon("tesseract.ico");
        _offIcon = LoadIcon("tesseract-off.ico");
        _onDimIcon = Dim(_onIcon);
        _offDimIcon = Dim(_offIcon);

        // Menu dessiné sur mesure (TrayMenuRenderer) : style Windows 11, clair ou sombre comme Windows.
        var menu = _menu = new Forms.ContextMenuStrip();
        _scale = menu.DeviceDpi / 96f;
        _renderer = new TrayMenuRenderer(_scale);
        _onLogo = LoadIcon("tesseract.ico", S(32)).ToBitmap();
        _offLogo = LoadIcon("tesseract-off.ico", S(32)).ToBitmap();
        menu.Renderer = _renderer;
        menu.Font = new Drawing.Font(TrayMenuRenderer.FontExists("Segoe UI Variable Text") ? "Segoe UI Variable Text" : "Segoe UI", 10f);
        menu.ShowCheckMargin = false;
        menu.ShowImageMargin = true;
        menu.ImageScalingSize = new Drawing.Size(S(24), S(16)); // la marge de gauche, où le renderer dessine l'icône
        menu.Padding = new Forms.Padding(0, S(4), 0, S(4));
        menu.DropShadowEnabled = Environment.OSVersion.Version.Build < 22000; // Windows 11 : coins arrondis, sans l'ombre carrée

        _header = Item(menu, "NewGenPeerBlock", "", () => OpenRequested?.Invoke());
        _header.Tag = new TrayMenuItemInfo("", IsHeader: true);
        _header.AutoSize = false;
        _header.Size = new Drawing.Size(S(310), S(54)); // fixe la largeur du menu : de la place à droite pour la coche
        Separator(menu);
        _showHide = Item(menu, "Afficher la fenêtre", "\uE7B3", () => ToggleWindowRequested?.Invoke());
        Separator(menu);
        _enabled = Item(menu, "Protection activée", "\uEA18", () => ProtectionRequested?.Invoke(true));
        _disabled = Item(menu, "Protection désactivée", "\uE785", () => ProtectionRequested?.Invoke(false));
        Separator(menu);
        _allowWeb = Item(menu, "Autoriser le web (HTTP/HTTPS)", "\uE774", () => AllowWebToggled?.Invoke());
        _web15 = Item(menu, "Autoriser le web pendant 15 min", "\uE916", () => AllowWebForRequested?.Invoke(15));
        _web60 = Item(menu, "Autoriser le web pendant 60 min", "\uE823", () => AllowWebForRequested?.Invoke(60));
        _webCancel = Item(menu, "", "\uE711", () => AllowWebForRequested?.Invoke(0));
        Separator(menu);
        _topmost = Item(menu, "Toujours au premier plan", "\uE718", () => AlwaysOnTopToggled?.Invoke());
        _update = Item(menu, "Mettre à jour les listes", "\uE895", () => UpdateListsRequested?.Invoke());
        Separator(menu);
        Item(menu, "Quitter", "\uE7E8", () => QuitRequested?.Invoke());
        menu.Opening += (_, _) => RefreshMenu();
        menu.Opened += (_, _) => _renderer.ApplyWindowStyle(menu.Handle);

        _notifyIcon = new Forms.NotifyIcon
        {
            Icon = _offIcon,
            Text = "NewGenPeerBlock",
            ContextMenuStrip = menu,
            Visible = true,
        };
        _notifyIcon.MouseClick += (_, e) =>
        {
            if (e.Button == Forms.MouseButtons.Left) OpenRequested?.Invoke();
        };
        _notifyIcon.BalloonTipClicked += (_, _) => OpenRequested?.Invoke();
        _blinkTimer.Tick += (_, _) => BlinkStep();
    }

    private int S(float value) => (int)Math.Round(value * _scale);

    private Forms.ToolStripMenuItem Item(Forms.ContextMenuStrip menu, string text, string glyph, Action click)
    {
        var item = new Forms.ToolStripMenuItem(text)
        {
            Tag = new TrayMenuItemInfo(glyph),
            Padding = new Forms.Padding(0, S(5), 0, S(5)),
        };
        item.Click += (_, _) => click();
        menu.Items.Add(item);
        return item;
    }

    private void Separator(Forms.ContextMenuStrip menu) =>
        menu.Items.Add(new Forms.ToolStripSeparator { AutoSize = false, Height = S(9) });

    /// <summary>Coches, textes et choix grisés, d'après l'état de l'appli au moment du clic droit.</summary>
    private void RefreshMenu()
    {
        // Thème de Windows relu à chaque ouverture : passer Windows en clair ou en sombre change aussi le menu.
        _renderer.Palette = TrayMenuPalette.FromWindows();
        _menu.BackColor = _renderer.Palette.Back;
        _renderer.ProtectionActive = _active;
        _renderer.Logo = _active ? _onLogo : _offLogo;
        if (MenuState?.Invoke() is not { } state) return;
        _renderer.ProtectionActive = state.ProtectionActive;
        _renderer.Logo = state.ProtectionActive ? _onLogo : _offLogo;
        _showHide.Text = state.WindowVisible ? "Cacher la fenêtre" : "Afficher la fenêtre";
        _showHide.Tag = new TrayMenuItemInfo(state.WindowVisible ? "\uED1A" : "\uE7B3");
        _enabled.Checked = state.ProtectionActive;
        _disabled.Checked = !state.ProtectionActive;
        _enabled.Enabled = _disabled.Enabled = _update.Enabled = state.CanAct;
        _allowWeb.Checked = state.AllowWeb;
        bool temporary = state.WebUntil > DateTime.Now && !state.AllowWeb;
        _webCancel.Visible = temporary;
        _webCancel.Text = $"Web autorisé jusqu'à {state.WebUntil:HH:mm} : annuler";
        _allowWeb.Enabled = _web15.Enabled = _web60.Enabled = _webCancel.Enabled = state.CanAct;
        _web15.Enabled &= !state.AllowWeb;
        _web60.Enabled &= !state.AllowWeb;
        _topmost.Checked = state.AlwaysOnTop;
    }

    private static Drawing.Icon LoadIcon(string fileName) => LoadIcon(fileName, Forms.SystemInformation.SmallIconSize.Width);

    private static Drawing.Icon LoadIcon(string fileName, int size)
    {
        var uri = new Uri($"pack://application:,,,/Assets/{fileName}");
        using var stream = Application.GetResourceStream(uri).Stream;
        return new Drawing.Icon(stream, size, size);
    }

    /// <summary>La même icône, presque transparente : l'autre image du clignotement.</summary>
    private static Drawing.Icon Dim(Drawing.Icon icon)
    {
        using var source = icon.ToBitmap();
        using var dim = new Drawing.Bitmap(source.Width, source.Height, Drawing.Imaging.PixelFormat.Format32bppArgb);
        using (var g = Drawing.Graphics.FromImage(dim))
        {
            var matrix = new Drawing.Imaging.ColorMatrix { Matrix33 = 0.25f }; // 25 % d'opacité
            using var attributes = new Drawing.Imaging.ImageAttributes();
            attributes.SetColorMatrix(matrix);
            g.DrawImage(source, new Drawing.Rectangle(0, 0, dim.Width, dim.Height), 0, 0, source.Width, source.Height,
                Drawing.GraphicsUnit.Pixel, attributes);
        }
        IntPtr handle = dim.GetHicon();
        try { return (Drawing.Icon)Drawing.Icon.FromHandle(handle).Clone(); } // copie : le handle d'origine est libéré
        finally { DestroyIcon(handle); }
    }

    /// <summary>Texte affiché au survol (63 caractères max imposés par Windows).</summary>
    public void SetStatus(string text) =>
        _notifyIcon.Text = text.Length <= 63 ? text : text[..60] + "…";

    /// <summary>Bleu : protection activée. Rouge : désactivée.</summary>
    public void SetActive(bool active)
    {
        _active = active;
        if (!_blinkTimer.Enabled) _notifyIcon.Icon = active ? _onIcon : _offIcon;
    }

    /// <summary>Clignote environ 2 secondes (un nouveau paquet bloqué pendant le clignotement le prolonge).</summary>
    public void Blink()
    {
        _blinkLeft = BlinkSteps;
        if (!_blinkTimer.Enabled) _blinkTimer.Start();
    }

    private void BlinkStep()
    {
        _blinkLeft--;
        bool dim = _blinkLeft % 2 == 1;
        _notifyIcon.Icon = _active ? (dim ? _onDimIcon : _onIcon) : (dim ? _offDimIcon : _offIcon);
        if (_blinkLeft <= 0) _blinkTimer.Stop(); // nombre pair de changements : on finit sur l'icône normale
    }

    /// <summary>Notification Windows pour une connexion suspecte.</summary>
    public void NotifyDetection(Detection detection)
    {
        string title = detection.Action == "Bloquée" ? "Connexion bloquée" : "Connexion suspecte détectée";
        string domain = detection.Domain.Length > 0 ? " · " + detection.Domain : "";
        Notify(title, $"{detection.ProcessName} → {detection.Destination}{domain}\nListe(s) : {detection.Lists}", count: 1);
    }

    /// <summary>Notification Windows pour des paquets bloqués par le pare-feu (le premier est détaillé).</summary>
    public void NotifyBlocked(IReadOnlyList<BlockedPacketRow> packets)
    {
        if (packets.Count == 0) return;
        var p = packets[0];
        string who = p.Process.Length > 0 ? p.Process : (p.Direction == "Entrant" ? "Entrant" : "Un programme");
        Notify(packets.Count == 1 ? "Paquet bloqué" : $"{packets.Count} paquets bloqués",
            $"{who} → {p.Remote}{(p.Domain.Length > 0 ? " · " + p.Domain : "")} ({p.Protocol})\n{p.Lists}", packets.Count);
    }

    /// <summary>Au plus une notification toutes les 15 s ; les suivantes sont comptées dans la prochaine.</summary>
    private void Notify(string title, string text, int count)
    {
        if (DateTime.Now - _lastNotification < NotificationCooldown)
        {
            _silenced += count;
            return;
        }
        if (_silenced > 0) text += $"\n(+{_silenced} autre(s) depuis la dernière notification)";
        _silenced = 0;
        _lastNotification = DateTime.Now;
        _notifyIcon.ShowBalloonTip(5000, title, text, Forms.ToolTipIcon.Warning);
    }

    public void ShowInfo(string title, string text) =>
        _notifyIcon.ShowBalloonTip(4000, title, text, Forms.ToolTipIcon.Info);

    public void Dispose()
    {
        // Sans ça, une icône "fantôme" reste près de l'horloge jusqu'au survol.
        _blinkTimer.Dispose();
        _notifyIcon.Visible = false;
        _notifyIcon.Dispose();
        _onIcon.Dispose();
        _offIcon.Dispose();
        _onDimIcon.Dispose();
        _offDimIcon.Dispose();
        _onLogo.Dispose();
        _offLogo.Dispose();
        _menu.Dispose();
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    private static extern bool DestroyIcon(IntPtr handle);
}
