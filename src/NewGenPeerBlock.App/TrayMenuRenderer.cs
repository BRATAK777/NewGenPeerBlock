using System.Drawing;
using System.Drawing.Drawing2D;
using System.Drawing.Text;
using System.Runtime.InteropServices;
using Microsoft.Win32;
using Forms = System.Windows.Forms;

namespace NewGenPeerBlock.App;

/// <summary>Les couleurs du menu de l'icône, pour le thème clair ou sombre de Windows.</summary>
internal sealed record TrayMenuPalette(bool Dark, Color Back, Color Border, Color Text, Color Muted, Color Hover, Color Separator)
{
    public static TrayMenuPalette DarkTheme { get; } = new(true,
        Color.FromArgb(0x2B, 0x2B, 0x2B), Color.FromArgb(0x45, 0x45, 0x45), Color.FromArgb(0xF3, 0xF3, 0xF3),
        Color.FromArgb(0x8E, 0x8E, 0x8E), Color.FromArgb(0x3A, 0x3A, 0x3A), Color.FromArgb(0x40, 0x40, 0x40));

    public static TrayMenuPalette LightTheme { get; } = new(false,
        Color.FromArgb(0xF9, 0xF9, 0xF9), Color.FromArgb(0xDD, 0xDD, 0xDD), Color.FromArgb(0x1B, 0x1B, 0x1B),
        Color.FromArgb(0x8A, 0x8A, 0x8A), Color.FromArgb(0xEA, 0xEA, 0xEA), Color.FromArgb(0xE3, 0xE3, 0xE3));

    /// <summary>
    /// Le thème de la barre des tâches et des menus de Windows (Paramètres → Personnalisation → Couleurs → « Mode Windows »),
    /// relu à chaque ouverture du menu : il suit un changement sans redémarrer l'appli.
    /// </summary>
    public static TrayMenuPalette FromWindows()
    {
        try
        {
            using var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
            object? value = key?.GetValue("SystemUsesLightTheme") ?? key?.GetValue("AppsUseLightTheme");
            return value is int light && light == 0 ? DarkTheme : LightTheme;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException)
        {
            return LightTheme;
        }
    }

    /// <summary>Bleu (protection activée) ou rouge, un peu plus foncé sur fond clair pour rester lisible.</summary>
    public Color Accent(bool active) => active
        ? (Dark ? Color.FromArgb(0x60, 0xA5, 0xFA) : Color.FromArgb(0x25, 0x63, 0xEB))
        : (Dark ? Color.FromArgb(0xF8, 0x71, 0x71) : Color.FromArgb(0xDC, 0x26, 0x26));
}

/// <summary>Ce que le renderer doit savoir d'un choix du menu : son icône (Segoe Fluent Icons) ou s'il s'agit de l'en-tête.</summary>
internal sealed record TrayMenuItemInfo(string Glyph, bool IsHeader = false);

/// <summary>
/// Dessine le menu de l'icône dans le style des menus de Windows 11 : coins arrondis, icônes fines, survol arrondi,
/// coche à droite dans la couleur de la protection (bleu ou rouge), thème clair ou sombre comme Windows.
/// Le menu WinForms de base (gris, façon Windows 2000) ne suit pas le thème sombre : on dessine tout nous-mêmes.
/// </summary>
internal sealed class TrayMenuRenderer : Forms.ToolStripRenderer
{
    private const string CheckGlyph = "";
    private static readonly bool IsWindows11 = Environment.OSVersion.Version.Build >= 22000;

    private readonly string _iconFont = FontExists("Segoe Fluent Icons") ? "Segoe Fluent Icons" : "Segoe MDL2 Assets";
    private readonly float _scale;

    public TrayMenuRenderer(float scale) => _scale = scale;

    public TrayMenuPalette Palette { get; set; } = TrayMenuPalette.FromWindows();
    public bool ProtectionActive { get; set; }
    public Image? Logo { get; set; }

    private Color Accent => Palette.Accent(ProtectionActive);

    private int S(float value) => (int)Math.Round(value * _scale);

    /// <summary>
    /// La largeur vraiment visible d'une ligne. WinForms donne aux lignes une largeur plus grande que celle du menu
    /// (la marge de droite est comptée deux fois) : ce qui est dessiné au bord droit de la ligne tombe hors du menu.
    /// </summary>
    private static int VisibleWidth(Forms.ToolStripItem item) =>
        item.Owner is { } owner ? Math.Min(item.Width, owner.Width - item.Bounds.Left - 1) : item.Width;

    public static bool FontExists(string name)
    {
        using var font = new Font(name, 10f);
        return string.Equals(font.Name, name, StringComparison.OrdinalIgnoreCase);
    }

    protected override void OnRenderToolStripBackground(Forms.ToolStripRenderEventArgs e) =>
        e.Graphics.Clear(Palette.Back);

    protected override void OnRenderImageMargin(Forms.ToolStripRenderEventArgs e)
    {
        // Rien : pas de bande grise à gauche, le fond est uni.
    }

    protected override void OnRenderToolStripBorder(Forms.ToolStripRenderEventArgs e)
    {
        // Sous Windows 11, la bordure arrondie est tracée par Windows (voir ApplyWindowStyle).
        if (IsWindows11) return;
        using var pen = new Pen(Palette.Border);
        e.Graphics.DrawRectangle(pen, 0, 0, e.ToolStrip.Width - 1, e.ToolStrip.Height - 1);
    }

    protected override void OnRenderMenuItemBackground(Forms.ToolStripItemRenderEventArgs e)
    {
        var g = e.Graphics;
        var item = e.Item;
        if (item.Selected && item.Enabled)
        {
            g.SmoothingMode = SmoothingMode.AntiAlias;
            var rect = new Rectangle(S(4), 1, VisibleWidth(item) - S(8), item.Height - 2);
            using var path = RoundedRectangle(rect, S(4));
            using var brush = new SolidBrush(Palette.Hover);
            g.FillPath(brush, path);
        }

        // La coche, à droite. Dessinée ici et pas avec le texte : Windows limite le dessin du texte à sa zone.
        if (item is Forms.ToolStripMenuItem { Checked: true })
        {
            g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
            DrawGlyph(g, CheckGlyph, item.Enabled ? Accent : Palette.Muted, new Rectangle(VisibleWidth(item) - S(36), 0, S(24), item.Height), S(14));
        }
    }

    protected override void OnRenderItemCheck(Forms.ToolStripItemImageRenderEventArgs e)
    {
        // Rien ici : la coche est dessinée à droite (OnRenderMenuItemBackground).
    }

    protected override void OnRenderItemText(Forms.ToolStripItemTextRenderEventArgs e)
    {
        var g = e.Graphics;
        g.TextRenderingHint = TextRenderingHint.ClearTypeGridFit;
        var item = e.Item;
        var info = item.Tag as TrayMenuItemInfo;

        if (info?.IsHeader == true)
        {
            DrawHeader(g, item);
            return;
        }

        Color color = item.Enabled ? Palette.Text : Palette.Muted;

        // Icône dans la marge de gauche, couleur d'accent si le choix est coché.
        if (info is not null && info.Glyph.Length > 0)
        {
            var iconRect = new Rectangle(S(8), 0, e.TextRectangle.Left - S(8), item.Height);
            DrawGlyph(g, info.Glyph, item.Enabled && ((Forms.ToolStripMenuItem)item).Checked ? Accent : color, iconRect, S(16));
        }

        Forms.TextRenderer.DrawText(g, e.Text, e.TextFont, e.TextRectangle, color,
            Forms.TextFormatFlags.VerticalCenter | Forms.TextFormatFlags.Left | Forms.TextFormatFlags.EndEllipsis | Forms.TextFormatFlags.NoPrefix);
    }

    /// <summary>En-tête : le logo, le nom, et l'état de la protection en couleur.</summary>
    private void DrawHeader(Graphics g, Forms.ToolStripItem item)
    {
        int logo = S(30);
        int x = S(12);
        if (Logo is not null)
        {
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            g.DrawImage(Logo, new Rectangle(x, (item.Height - logo) / 2, logo, logo));
        }
        int textLeft = x + logo + S(12);
        var font = item.Font;
        using var bold = new Font(font.FontFamily, font.Size + 1.5f, FontStyle.Bold);
        using var small = new Font(font.FontFamily, font.Size - 0.5f);
        int titleHeight = Forms.TextRenderer.MeasureText("N", bold).Height;
        int subHeight = Forms.TextRenderer.MeasureText("N", small).Height;
        int top = (item.Height - titleHeight - subHeight) / 2;
        var flags = Forms.TextFormatFlags.Left | Forms.TextFormatFlags.NoPrefix | Forms.TextFormatFlags.EndEllipsis;
        Forms.TextRenderer.DrawText(g, "NewGenPeerBlock", bold, new Rectangle(textLeft, top, item.Width - textLeft, titleHeight), Palette.Text, flags);

        // Petite pastille de couleur avant l'état, comme dans la fenêtre.
        int dot = S(7);
        int subTop = top + titleHeight;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using (var brush = new SolidBrush(Accent))
            g.FillEllipse(brush, textLeft, subTop + (subHeight - dot) / 2, dot, dot);
        Forms.TextRenderer.DrawText(g, ProtectionActive ? "Protection activée" : "Protection désactivée", small,
            new Rectangle(textLeft + dot + S(6), subTop, item.Width - textLeft, subHeight), Accent, flags);
    }

    protected override void OnRenderSeparator(Forms.ToolStripSeparatorRenderEventArgs e)
    {
        int y = e.Item.Height / 2;
        using var pen = new Pen(Palette.Separator);
        e.Graphics.DrawLine(pen, S(12), y, VisibleWidth(e.Item) - S(12), y);
    }

    protected override void OnRenderArrow(Forms.ToolStripArrowRenderEventArgs e)
    {
        // Pas de sous-menu.
    }

    private void DrawGlyph(Graphics g, string glyph, Color color, Rectangle area, int pixelSize)
    {
        using var font = new Font(_iconFont, pixelSize, GraphicsUnit.Pixel);
        Forms.TextRenderer.DrawText(g, glyph, font, area, color,
            Forms.TextFormatFlags.HorizontalCenter | Forms.TextFormatFlags.VerticalCenter | Forms.TextFormatFlags.NoPadding | Forms.TextFormatFlags.NoPrefix);
    }

    private static GraphicsPath RoundedRectangle(Rectangle r, int radius)
    {
        int d = radius * 2;
        var path = new GraphicsPath();
        path.AddArc(r.Left, r.Top, d, d, 180, 90);
        path.AddArc(r.Right - d, r.Top, d, d, 270, 90);
        path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
        path.AddArc(r.Left, r.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    /// <summary>Windows 11 : coins arrondis et bordure aux couleurs du thème (sans effet sur Windows 10).</summary>
    public void ApplyWindowStyle(IntPtr handle)
    {
        if (!IsWindows11 || handle == IntPtr.Zero) return;
        int round = DwmwcpRound;
        DwmSetWindowAttribute(handle, DwmwaWindowCornerPreference, ref round, sizeof(int));
        var c = Palette.Border;
        int border = c.R | c.G << 8 | c.B << 16;
        DwmSetWindowAttribute(handle, DwmwaBorderColor, ref border, sizeof(int));
    }

    private const int DwmwaWindowCornerPreference = 33;
    private const int DwmwaBorderColor = 34;
    private const int DwmwcpRound = 2;

    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
}
