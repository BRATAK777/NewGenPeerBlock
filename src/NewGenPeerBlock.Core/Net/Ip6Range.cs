using System.Globalization;

namespace NewGenPeerBlock.Core.Net;

/// <summary>Une plage d'adresses IPv6, bornes incluses (le pendant de <see cref="IpRange"/>).</summary>
public readonly record struct Ip6Range(UInt128 Start, UInt128 End)
{
    public static Ip6Range Single(UInt128 ip) => new(ip, ip);

    /// <summary>Réseau CIDR, ex : 2001:db8::/32.</summary>
    public static Ip6Range FromCidr(UInt128 network, int prefix)
    {
        if (prefix is < 0 or > 128) throw new ArgumentOutOfRangeException(nameof(prefix));
        UInt128 mask = prefix == 0 ? UInt128.Zero : UInt128.MaxValue << (128 - prefix);
        UInt128 start = network & mask;
        return new Ip6Range(start, start | ~mask);
    }

    public bool Contains(UInt128 ip) => ip >= Start && ip <= End;

    /// <summary>"2001:db8::1", "2001:db8::/32" ou "2001:db8::-2001:db8::ffff".</summary>
    public static bool TryParse(ReadOnlySpan<char> text, out Ip6Range range)
    {
        range = default;
        text = text.Trim();

        int slash = text.IndexOf('/');
        if (slash >= 0)
        {
            if (!IPv6.TryParse(text[..slash], out UInt128 network)) return false;
            if (!int.TryParse(text[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out int prefix)
                || prefix > 128)
                return false;
            range = FromCidr(network, prefix);
            return true;
        }

        int dash = text.IndexOf('-');
        if (dash >= 0)
        {
            if (!IPv6.TryParse(text[..dash].Trim(), out UInt128 first)
                || !IPv6.TryParse(text[(dash + 1)..].Trim(), out UInt128 last)
                || last < first)
                return false;
            range = new Ip6Range(first, last);
            return true;
        }

        if (!IPv6.TryParse(text, out UInt128 ip)) return false;
        range = Single(ip);
        return true;
    }

    /// <summary>Format accepté par le pare-feu Windows : "2001:db8::1" ou "2001:db8::-2001:db8::ffff".</summary>
    public string ToFirewallString() =>
        Start == End ? IPv6.Format(Start) : $"{IPv6.Format(Start)}-{IPv6.Format(End)}";

    public override string ToString() => ToFirewallString();
}
