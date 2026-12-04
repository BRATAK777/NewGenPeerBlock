using System.Globalization;

namespace NewGenPeerBlock.Core.Net;

/// <summary>
/// Une plage d'adresses IPv4, bornes incluses. Une IP seule est une plage
/// dont le début et la fin sont égaux.
/// </summary>
public readonly record struct IpRange(uint Start, uint End)
{
    public static IpRange Single(uint ip) => new(ip, ip);

    /// <summary>Construit la plage d'un réseau CIDR, ex : 10.0.0.0/8.</summary>
    public static IpRange FromCidr(uint network, int prefix)
    {
        if (prefix is < 0 or > 32) throw new ArgumentOutOfRangeException(nameof(prefix));
        uint mask = prefix == 0 ? 0u : uint.MaxValue << (32 - prefix);
        uint start = network & mask;
        return new IpRange(start, start | ~mask);
    }

    public bool Contains(uint ip) => ip >= Start && ip <= End;

    /// <summary>Nombre d'adresses dans la plage (ulong car 0.0.0.0/0 = 2^32).</summary>
    public ulong AddressCount => (ulong)End - Start + 1;

    /// <summary>
    /// Accepte les trois formats rencontrés dans les listes :
    /// "1.2.3.4", "1.2.3.0/24" et "1.2.3.0-1.2.3.255".
    /// </summary>
    public static bool TryParse(ReadOnlySpan<char> text, out IpRange range)
    {
        range = default;
        text = text.Trim();

        int slash = text.IndexOf('/');
        if (slash >= 0)
        {
            if (!IPv4.TryParse(text[..slash], out uint network)) return false;
            if (!int.TryParse(text[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int prefix)
                || prefix > 32)
                return false;
            range = FromCidr(network, prefix);
            return true;
        }

        int dash = text.IndexOf('-');
        if (dash >= 0)
        {
            if (!IPv4.TryParse(text[..dash].Trim(), out uint first)
                || !IPv4.TryParse(text[(dash + 1)..].Trim(), out uint last)
                || last < first)
                return false;
            range = new IpRange(first, last);
            return true;
        }

        if (!IPv4.TryParse(text, out uint ip)) return false;
        range = Single(ip);
        return true;
    }

    /// <summary>Format accepté par le pare-feu Windows : "1.2.3.4" ou "1.2.3.0-1.2.3.255".</summary>
    public string ToFirewallString() =>
        Start == End ? IPv4.Format(Start) : $"{IPv4.Format(Start)}-{IPv4.Format(End)}";

    public override string ToString() => ToFirewallString();
}
