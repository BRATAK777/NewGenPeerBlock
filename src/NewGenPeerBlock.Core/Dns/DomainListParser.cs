using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Core.Dns;

/// <summary>
/// Lit les listes de noms de domaine, quel que soit leur format :
/// <list type="bullet">
/// <item>fichier hosts : "127.0.0.1 site.com" ou "0.0.0.0 site.com autre.com"</item>
/// <item>un domaine par ligne : "site.com"</item>
/// <item>joker : "*.site.com" (on garde "site.com")</item>
/// </list>
/// Les commentaires, "localhost" et les entrées invalides sont ignorés.
/// </summary>
public static class DomainListParser
{
    private static readonly HashSet<string> Ignored = new(StringComparer.OrdinalIgnoreCase)
    {
        "localhost", "localhost.localdomain", "local", "broadcasthost", "0.0.0.0",
        "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
        "ip6-allnodes", "ip6-allrouters", "ip6-allhosts",
    };

    private static readonly char[] Whitespace = [' ', '\t'];

    public static IEnumerable<string> Parse(TextReader reader)
    {
        string? line;
        while ((line = reader.ReadLine()) is not null)
        {
            foreach (var domain in ParseLine(line))
                yield return domain;
        }
    }

    public static IEnumerable<string> ParseLine(string line)
    {
        int comment = line.IndexOf('#');
        if (comment >= 0) line = line[..comment];
        var tokens = line.Split(Whitespace, StringSplitOptions.RemoveEmptyEntries);
        if (tokens.Length == 0 || tokens[0].StartsWith('!')) yield break;

        // Format hosts : la 1re colonne est une adresse IP, les suivantes sont des domaines.
        bool hostsFormat = tokens.Length >= 2 && (IPv4.TryParse(tokens[0], out _) || tokens[0].Contains(':'));
        foreach (var token in hostsFormat ? tokens.Skip(1) : tokens.Take(1))
        {
            string domain = Normalize(token);
            if (IsValidDomain(domain) && !Ignored.Contains(domain))
                yield return domain;
        }
    }

    /// <summary>"*.Site.COM." → "site.com".</summary>
    public static string Normalize(string token)
    {
        string d = token.Trim().ToLowerInvariant();
        if (d.StartsWith("*.")) d = d[2..];
        return d.TrimEnd('.');
    }

    /// <summary>Nom de domaine plausible : au moins un point, étiquettes de 1 à 63 caractères a-z 0-9 - _.</summary>
    public static bool IsValidDomain(string domain)
    {
        if (domain.Length is < 3 or > 253 || !domain.Contains('.')) return false;
        if (IPv4.TryParse(domain, out _)) return false;

        foreach (var label in domain.Split('.'))
        {
            if (label.Length is 0 or > 63 || label[0] == '-' || label[^1] == '-') return false;
            foreach (char c in label)
            {
                if (!(c is >= 'a' and <= 'z' or >= '0' and <= '9' or '-' or '_')) return false;
            }
        }
        return true;
    }
}
