using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace NewGenPeerBlock.Core.Net;

/// <summary>
/// Une adresse IPv6 tient sur 128 bits : on la range dans un <see cref="UInt128"/>
/// (nouveau type de .NET 7+), exactement comme l'IPv4 dans un entier 32 bits.
/// Les comparaisons et les plages marchent donc de la même façon.
/// </summary>
public static class IPv6
{
    /// <summary>Préfixe ::ffff:0:0/96 : une adresse IPv4 écrite en IPv6 (sockets "double pile").</summary>
    private static readonly UInt128 V4MappedPrefix = new(0, 0x0000_FFFF_0000_0000);

    /// <summary>Analyse "2001:db8::1". Refuse l'IPv4 et les identifiants de zone (%12).</summary>
    public static bool TryParse(ReadOnlySpan<char> text, out UInt128 ip)
    {
        ip = default;
        if (text.IndexOf(':') < 0 || text.IndexOf('%') >= 0) return false;
        if (!IPAddress.TryParse(text, out var address) || address.AddressFamily != AddressFamily.InterNetworkV6) return false;
        ip = FromBytes(address.GetAddressBytes());
        return true;
    }

    /// <summary>16 octets en ordre réseau → entier 128 bits.</summary>
    public static UInt128 FromBytes(ReadOnlySpan<byte> bytes) =>
        new(BinaryPrimitives.ReadUInt64BigEndian(bytes[..8]), BinaryPrimitives.ReadUInt64BigEndian(bytes[8..16]));

    public static string Format(UInt128 ip)
    {
        Span<byte> bytes = stackalloc byte[16];
        BinaryPrimitives.WriteUInt64BigEndian(bytes[..8], (ulong)(ip >> 64));
        BinaryPrimitives.WriteUInt64BigEndian(bytes[8..], (ulong)ip);
        return new IPAddress(bytes).ToString();
    }

    /// <summary>::ffff:1.2.3.4 est en réalité l'IPv4 1.2.3.4.</summary>
    public static bool IsV4Mapped(UInt128 ip) => (ip >> 32) == (V4MappedPrefix >> 32);
}

/// <summary>Une adresse IP, v4 ou v6, telle qu'on la voit dans une connexion.</summary>
public readonly record struct NetAddress(UInt128 Value, bool IsV6)
{
    public static NetAddress V4(uint ip) => new(ip, false);

    /// <summary>Une IPv4 "déguisée" en IPv6 (::ffff:a.b.c.d) redevient une IPv4.</summary>
    public static NetAddress V6(UInt128 ip) => IPv6.IsV4Mapped(ip) ? V4((uint)ip) : new(ip, true);

    public uint AsV4 => (uint)Value;
    public bool IsUnspecified => Value == UInt128.Zero;

    public static bool TryParse(ReadOnlySpan<char> text, out NetAddress address)
    {
        text = text.Trim();
        if (IPv4.TryParse(text, out uint v4)) { address = V4(v4); return true; }
        if (text.Length > 2 && text[0] == '[' && text[^1] == ']') text = text[1..^1];
        if (IPv6.TryParse(text, out UInt128 v6)) { address = V6(v6); return true; }
        address = default;
        return false;
    }

    /// <summary>"1.2.3.4:443" ou "[2001:db8::1]:443".</summary>
    public string WithPort(int port) => IsV6 ? $"[{this}]:{port}" : $"{this}:{port}";

    public override string ToString() => IsV6 ? IPv6.Format(Value) : IPv4.Format(AsV4);
}
