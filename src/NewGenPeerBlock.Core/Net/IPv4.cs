namespace NewGenPeerBlock.Core.Net;

/// <summary>
/// Outils pour manipuler une adresse IPv4 sous forme d'entier 32 bits.
/// Exemple : 1.2.3.4 devient 0x01020304. Stocker les IP en nombres rend
/// les comparaisons et les plages (début / fin) très rapides.
/// </summary>
public static class IPv4
{
    /// <summary>
    /// Analyse strictement "a.b.c.d" (4 octets de 0 à 255, rien d'autre).
    /// On n'utilise pas IPAddress.TryParse car il accepte des formes
    /// bizarres comme "1" (= 0.0.0.1) qui fausseraient les listes.
    /// </summary>
    public static bool TryParse(ReadOnlySpan<char> text, out uint ip)
    {
        ip = 0;
        int parts = 0, value = 0, digits = 0;

        foreach (char c in text)
        {
            if (c is >= '0' and <= '9')
            {
                value = value * 10 + (c - '0');
                digits++;
                if (digits > 3 || value > 255) return false;
            }
            else if (c == '.')
            {
                if (digits == 0 || parts == 3) return false;
                ip = (ip << 8) | (uint)value;
                parts++;
                value = 0;
                digits = 0;
            }
            else
            {
                return false;
            }
        }

        if (parts != 3 || digits == 0) return false;
        ip = (ip << 8) | (uint)value;
        return true;
    }

    /// <summary>Convertit l'entier 32 bits en texte "a.b.c.d".</summary>
    public static string Format(uint ip) =>
        $"{ip >> 24}.{(ip >> 16) & 0xFF}.{(ip >> 8) & 0xFF}.{ip & 0xFF}";
}
