using System.Globalization;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Core.Lists;

/// <summary>
/// Une ligne de liste reconnue : la plage (IPv4, ou IPv6 dans <see cref="Range6"/>), son score éventuel,
/// et son nom quand la liste en donne un (formats P2P et DAT : « FBI », « Central Intelligence Agency »…).
/// </summary>
public readonly record struct ParsedEntry(IpRange Range, int Score, Ip6Range? Range6 = null, string? Name = null)
{
    public bool IsV6 => Range6.HasValue;
}

/// <summary>
/// Lit les formats de listes les plus courants, sans avoir besoin de savoir
/// d'où vient le fichier :
/// <list type="bullet">
/// <item>une IP par ligne (Feodo Tracker, CINS, Emerging Threats, Tor)</item>
/// <item>CIDR avec commentaire : "1.2.3.0/24 ; SBL123" (Spamhaus DROP)</item>
/// <item>IP + score : "1.2.3.4	7" (IPsum)</item>
/// <item>format P2P historique de PeerBlock : "Nom:1.2.3.0-1.2.3.255"</item>
/// <item>format DAT d'eMule : "001.002.003.000 - 001.002.003.255 , 000 , Nom"</item>
/// <item>début et fin séparés par une tabulation : "1.2.3.0	1.2.3.255	24" (DShield)</item>
/// <item>IPv6 : "2001:db8::/32 ; SBL123" (Spamhaus DROPv6, ipdeny…)</item>
/// </list>
/// Les lignes vides et les commentaires (# ou ;) sont ignorés.
/// </summary>
public static class IpListParser
{
    private static readonly char[] Separators = [' ', '\t', ','];

    public static IEnumerable<ParsedEntry> Parse(TextReader reader)
    {
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            if (TryParseLine(line, out var entry))
                yield return entry;
        }
    }

    public static bool TryParseLine(string line, out ParsedEntry entry)
    {
        entry = default;
        ReadOnlySpan<char> s = line.AsSpan().Trim();
        if (s.IsEmpty || s[0] is '#' or ';') return false;

        // Format P2P de PeerBlock : le nom peut contenir des espaces, la plage est après le dernier ':'.
        int colon = s.LastIndexOf(':');
        if (colon > 0 && IpRange.TryParse(s[(colon + 1)..], out var p2pRange))
        {
            var p2pName = s[..colon].Trim();
            entry = new ParsedEntry(p2pRange, 1, Name: p2pName.IsEmpty ? null : RangeNameText.Clean(p2pName.ToString()));
            return true;
        }

        // Format DAT d'eMule / iBlocklist : "001.000.128.000 - 001.000.255.255 , 000 , Nom".
        // Le 2e champ est un niveau : en dessous de 128 on bloque, à partir de 128 la plage est autorisée.
        int firstComma = s.IndexOf(',');
        var head = firstComma >= 0 ? s[..firstComma] : s;
        if (head.IndexOf('-') > 0 && IpRange.TryParse(head, out var datRange))
        {
            string? datName = null;
            if (firstComma >= 0)
            {
                var fields = s[(firstComma + 1)..];
                int nextComma = fields.IndexOf(',');
                var level = (nextComma >= 0 ? fields[..nextComma] : fields).Trim();
                if (int.TryParse(level, NumberStyles.None, CultureInfo.InvariantCulture, out int lvl) && lvl >= 128)
                    return false;
                if (nextComma >= 0 && fields[(nextComma + 1)..].Trim() is { IsEmpty: false } name)
                    datName = name.ToString();
            }
            entry = new ParsedEntry(datRange, 1, Name: datName);
            return true;
        }

        // Commentaire en fin de ligne.
        int comment = s.IndexOfAny('#', ';');
        if (comment >= 0) s = s[..comment].TrimEnd();

        // Premier mot : l'adresse ou la plage. Deuxième mot éventuel : le score, ou la fin de la plage.
        int sep = s.IndexOfAny(Separators);
        var first = sep >= 0 ? s[..sep] : s;
        var rest = sep >= 0 ? s[(sep + 1)..].Trim() : [];
        int sep2 = rest.IndexOfAny(Separators);
        var second = sep2 >= 0 ? rest[..sep2] : rest;

        if (!IpRange.TryParse(first, out var range))
        {
            if (!Ip6Range.TryParse(first, out var range6)) return false;
            entry = new ParsedEntry(default, 1, range6);
            return true;
        }

        int score = 1;
        if (IPv4.TryParse(second, out uint end) && end >= range.Start && range.Start == range.End)
            range = new IpRange(range.Start, end); // "début fin" (DShield)
        else if (int.TryParse(second, NumberStyles.None, CultureInfo.InvariantCulture, out int parsedScore))
            score = parsedScore;

        entry = new ParsedEntry(range, score);
        return true;
    }
}
