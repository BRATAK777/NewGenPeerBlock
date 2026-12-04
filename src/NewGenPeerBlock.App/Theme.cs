using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Interop;
using System.Windows.Media;
using System.Windows.Media.Animation;

namespace NewGenPeerBlock.App;

/// <summary>
/// Les couleurs de toute l'interface suivent la protection : bleu quand elle est activée, rouge sinon.
/// Chaque couleur du thème est un pinceau de App.xaml, utilisé en DynamicResource : on anime sa couleur,
/// et tout ce qui l'utilise (fond, barre latérale, cartes, bordures, boutons, graphiques) change ensemble.
/// </summary>
public static class Theme
{
    private static readonly Duration Transition = TimeSpan.FromMilliseconds(500);

    /// <summary>Clé du pinceau → (couleur protection activée, couleur protection désactivée).</summary>
    private static readonly (string Key, Color On, Color Off)[] Palette =
    [
        ("BackgroundBrush", Hex("#0A0E16"), Hex("#100A0C")),
        ("SidebarBrush",    Hex("#0D1220"), Hex("#150C0F")),
        ("PanelBrush",      Hex("#D9111827"), Hex("#D91A1013")), // verre : légèrement transparent
        ("Panel2Brush",     Hex("#172036"), Hex("#24151A")),
        ("LineBrush",       Hex("#22304A"), Hex("#3A2228")),
        ("HeaderBrush",     Hex("#0E1524"), Hex("#160C0F")),
        ("AltRowBrush",     Hex("#40172036"), Hex("#4024151A")),
        ("SelectionBrush",  Hex("#1D3566"), Hex("#5A1E26")),
        ("AccentBrush",     Hex("#3B82F6"), Hex("#EF4444")),
        ("AccentSoftBrush", Hex("#16264A"), Hex("#3A1519")),
        ("AccentTextBrush", Hex("#7DB3FF"), Hex("#FF8A8A")),
    ];

    public static bool IsActive { get; private set; }

    /// <summary>Passe au bleu (<paramref name="active"/>) ou au rouge, en fondu sauf au démarrage.</summary>
    public static void Apply(bool active, bool animate = true)
    {
        IsActive = active;
        var resources = Application.Current.Resources;
        foreach (var (key, on, off) in Palette)
        {
            var color = active ? on : off;
            if (resources[key] is SolidColorBrush { IsFrozen: false } brush)
            {
                if (animate)
                    brush.BeginAnimation(SolidColorBrush.ColorProperty,
                        new ColorAnimation(color, Transition) { EasingFunction = new CubicEase { EasingMode = EasingMode.EaseInOut } });
                else
                {
                    brush.BeginAnimation(SolidColorBrush.ColorProperty, null);
                    brush.Color = color;
                }
            }
            else
            {
                resources[key] = new SolidColorBrush(color); // pinceau figé par WPF : on le remplace
            }
        }
        resources["AccentColor"] = active ? Hex("#3B82F6") : Hex("#EF4444");

        foreach (Window window in Application.Current.Windows) TintTitleBar(window);
    }

    /// <summary>Barre de titre de Windows 11 aux couleurs du thème (sans effet sur Windows 10).</summary>
    public static void TintTitleBar(Window window)
    {
        var handle = new WindowInteropHelper(window).Handle;
        if (handle == IntPtr.Zero) return;
        var (key, on, off) = Palette[1]; // la couleur de la barre latérale
        var color = IsActive ? on : off;
        int dark = 1, caption = color.R | color.G << 8 | color.B << 16, text = 0xF2ECE8;
        DwmSetWindowAttribute(handle, DwmwaUseImmersiveDarkMode, ref dark, sizeof(int));
        DwmSetWindowAttribute(handle, DwmwaCaptionColor, ref caption, sizeof(int));
        DwmSetWindowAttribute(handle, DwmwaTextColor, ref text, sizeof(int));
    }

    private static Color Hex(string value) => (Color)ColorConverter.ConvertFromString(value);

    private const int DwmwaUseImmersiveDarkMode = 20;
    private const int DwmwaCaptionColor = 35;
    private const int DwmwaTextColor = 36;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
}
