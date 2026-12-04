using System.Globalization;

namespace NewGenPeerBlock.Core.Lists;

/// <summary>
/// Remet en forme le nom d'une plage. Certaines listes iBlocklist (Government) collent le pays au nom :
/// « Central Intelligence AgencyUnited States ». On le sépare : « Central Intelligence Agency (United States) ».
/// Les noms de pays viennent de .NET (RegionInfo), plus les formes officielles utilisées par les registres.
/// </summary>
public static class RangeNameText
{
    private static readonly HashSet<string> Countries = BuildCountries();

    public static string Clean(string name)
    {
        // Chaque majuscule collée à ce qui précède (« …yU… », « OJSCR… ») peut être le début d'un pays collé.
        for (int i = 1; i < name.Length; i++)
        {
            if (!char.IsUpper(name[i]) || !(char.IsLetterOrDigit(name[i - 1]) || name[i - 1] is ')' or '.')) continue;
            string country = name[i..];
            if (Countries.Contains(country)) return $"{name[..i].TrimEnd()} ({country})";
        }
        return name;
    }

    private static HashSet<string> BuildCountries()
    {
        var names = new HashSet<string>(StringComparer.Ordinal)
        {
            "United States", "United Kingdom", "Russian Federation", "Korea, Republic of", "Iran, Islamic Republic of",
            "Viet Nam", "Taiwan", "Hong Kong", "Czech Republic", "Moldova, Republic of", "Tanzania, United Republic of",
            "Venezuela", "Bolivia", "Syrian Arab Republic", "Libyan Arab Jamahiriya", "Macedonia", "European Union",
        };
        foreach (var culture in CultureInfo.GetCultures(CultureTypes.SpecificCultures))
        {
            try { names.Add(new RegionInfo(culture.Name).EnglishName); }
            catch (ArgumentException) { }
        }
        return names;
    }
}
