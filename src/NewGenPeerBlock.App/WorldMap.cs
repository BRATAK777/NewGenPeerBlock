using System.IO;
using System.Windows;
using System.Windows.Media;
using NewGenPeerBlock.App.ViewModels;
using NewGenPeerBlock.Core.Net;
using NewGenPeerBlock.Core.Reports;

namespace NewGenPeerBlock.App;

/// <summary>Un pays de la carte du tableau de bord : son contour, et combien de paquets bloqués vont vers lui.</summary>
public sealed class MapCountry : ObservableObject
{
    private int _count;
    private double _level;

    public MapCountry(string code, string name, Geometry shape)
    {
        Code = code;
        Name = name;
        Shape = shape;
    }

    public string Code { get; }
    public string Name { get; }
    public Geometry Shape { get; }

    public int Count
    {
        get => _count;
        set
        {
            if (!Set(ref _count, value)) return;
            OnPropertyChanged(nameof(HasData));
            OnPropertyChanged(nameof(Tip));
        }
    }

    /// <summary>Intensité de 0,25 à 1 (opacité de la couleur d'accent), sur une échelle logarithmique.</summary>
    public double Level { get => _level; set => Set(ref _level, value); }

    public bool HasData => _count > 0;

    public string Tip => _count == 0 ? $"{Name} : rien de bloqué" : $"{Name} : {_count:N0} paquet(s) bloqué(s)";
}

/// <summary>
/// La carte du monde du tableau de bord. Les contours viennent de Natural Earth (domaine public), convertis par
/// tools/world.py en chemins WPF dans Assets/world.txt (projection équirectangulaire, 720 × 288 px).
/// Chargée une seule fois : les formes sont figées (Freeze), seules les couleurs changent.
/// </summary>
public static class WorldMap
{
    public const double Width = 720;
    public const double Height = 288;

    private static readonly Lazy<IReadOnlyList<(string Code, string Name, Geometry Shape, string Path)>> Shapes = new(Load);

    /// <summary>Nom français du pays : celui de Natural Earth, sinon celui de Windows, sinon le code.</summary>
    public static string NameOf(string code) =>
        Shapes.Value.FirstOrDefault(s => s.Code == code).Name ?? CountryDatabase.NameOf(code);

    /// <summary>Une nouvelle série de pays pour la carte (formes partagées).</summary>
    public static IReadOnlyList<MapCountry> CreateCountries() =>
        Shapes.Value.Select(s => new MapCountry(s.Code, s.Name, s.Shape)).ToList();

    /// <summary>Les contours en texte, pour la carte SVG du rapport HTML (la syntaxe des chemins WPF est celle du SVG).</summary>
    public static IReadOnlyList<MapShape> ReportShapes() =>
        Shapes.Value.Select(s => new MapShape(s.Code, s.Name, s.Path)).ToList();

    private static IReadOnlyList<(string, string, Geometry, string)> Load()
    {
        var shapes = new List<(string, string, Geometry, string)>();
        try
        {
            var info = Application.GetResourceStream(new Uri("pack://application:,,,/Assets/world.txt"));
            using var reader = new StreamReader(info.Stream);
            while (reader.ReadLine() is { } line)
            {
                if (line.Length == 0 || line[0] == '#') continue;
                string[] parts = line.Split('|', 3);
                if (parts.Length != 3) continue;
                var geometry = Geometry.Parse(parts[2]);
                geometry.Freeze();
                shapes.Add((parts[0], parts[1], geometry, parts[2]));
            }
        }
        catch (Exception ex) when (ex is IOException or FormatException or InvalidOperationException)
        {
            // carte indisponible : le tableau de bord garde le classement des pays
        }
        return shapes;
    }
}
