using System.Net.NetworkInformation;
using NewGenPeerBlock.Core.Firewall;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Tests;

public class VpnKillSwitchTests
{
    private static readonly NetworkAdapterInfo[] Adapters =
    [
        new("Wi-Fi", "Intel(R) Wi-Fi 6E AX211", true, false),
        new("Ethernet", "Realtek PCIe GbE", false, false),
        new("Mullvad", "Mullvad Wintun Adapter", true, true),
    ];

    private static NetAddress Ip(string text)
    {
        Assert.True(NetAddress.TryParse(text, out var a));
        return a;
    }

    private static bool Blocks(string firewallList, string ip) =>
        firewallList.Split(',').Any(entry =>
            IpSet.TryParseEntry(entry, out var v4, out var v6, out bool isV6) &&
            (isV6 ? Ip(ip).IsV6 && v6.Contains(Ip(ip).Value) : !Ip(ip).IsV6 && v4.Contains(Ip(ip).AsV4)));

    [Fact]
    public void Blocks_every_card_except_the_vpn_one()
    {
        var plan = VpnKillSwitch.Plan(Adapters, "mullvad", allowLan: true, []);
        Assert.Equal(["Wi-Fi", "Ethernet"], plan.Interfaces); // l'Ethernet débranché aussi : il est couvert s'il revient
    }

    [Fact]
    public void Lets_the_vpn_server_and_the_local_network_through()
    {
        var plan = VpnKillSwitch.Plan(Adapters, "Mullvad", allowLan: true, [Ip("185.65.135.1"), Ip("2a03:1b20::1")]);
        Assert.True(Blocks(plan.RemoteV4, "8.8.8.8"));
        Assert.True(Blocks(plan.RemoteV4, "185.65.135.2"));
        Assert.False(Blocks(plan.RemoteV4, "185.65.135.1"));   // le serveur VPN : la reconnexion reste possible
        Assert.False(Blocks(plan.RemoteV4, "192.168.1.1"));    // la box
        Assert.False(Blocks(plan.RemoteV4, "10.1.2.3"));
        Assert.False(Blocks(plan.RemoteV4, "255.255.255.255")); // DHCP
        Assert.True(Blocks(plan.RemoteV6, "2001:4860::8888"));
        Assert.False(Blocks(plan.RemoteV6, "2a03:1b20::1"));
        Assert.False(Blocks(plan.RemoteV6, "fe80::1"));
    }

    [Fact]
    public void Without_lan_only_the_vpn_server_is_allowed()
    {
        var plan = VpnKillSwitch.Plan(Adapters, "Mullvad", allowLan: false, [Ip("185.65.135.1")]);
        Assert.True(Blocks(plan.RemoteV4, "192.168.1.1"));
        Assert.False(Blocks(plan.RemoteV4, "185.65.135.1"));
        Assert.Equal("0.0.0.0-185.65.135.0,185.65.135.2-255.255.255.255", plan.RemoteV4);
    }

    [Fact]
    public void A_missing_vpn_card_means_everything_is_cut()
    {
        var plan = VpnKillSwitch.Plan(Adapters.Where(a => a.Name != "Mullvad"), "Mullvad", true, []);
        Assert.Equal(2, plan.Interfaces.Count);
        Assert.False(VpnKillSwitch.IsVpnUp(Adapters.Where(a => a.Name != "Mullvad"), "Mullvad"));
        Assert.True(VpnKillSwitch.IsVpnUp(Adapters, "mullvad"));
        Assert.True(VpnKillSwitch.Plan([Adapters[2]], "Mullvad", true, []).IsEmpty);
    }

    [Fact]
    public void Recognizes_vpn_cards()
    {
        Assert.True(VpnKillSwitch.LooksLikeVpn("ProtonVPN", "ProtonVPN Tunnel", NetworkInterfaceType.Ethernet));
        Assert.True(VpnKillSwitch.LooksLikeVpn("Ethernet 3", "TAP-Windows Adapter V9", NetworkInterfaceType.Ethernet));
        Assert.True(VpnKillSwitch.LooksLikeVpn("wg0", "WireGuard Tunnel", NetworkInterfaceType.Unknown));
        Assert.True(VpnKillSwitch.LooksLikeVpn("Connexion", "", NetworkInterfaceType.Ppp));
        Assert.False(VpnKillSwitch.LooksLikeVpn("Wi-Fi", "Intel(R) Wi-Fi 6E AX211", NetworkInterfaceType.Wireless80211));
        Assert.True(VpnKillSwitch.LooksLikeVpn("Ethernet 2", "OpenVPN Data Channel Offload for CyberGhost VPN", NetworkInterfaceType.Ethernet));
        Assert.False(VpnKillSwitch.LooksLikeVpn("Teredo Tunneling Pseudo-Interface", "Microsoft Teredo Tunneling Adapter", NetworkInterfaceType.Tunnel));
    }

    [Fact]
    public void Parses_server_addresses_and_names()
    {
        Assert.True(VpnKillSwitch.TryParseServers("185.65.135.1, fr-par.vpn.example.net;2a03:1b20::1", out var ips, out var names, out _));
        Assert.Equal(2, ips.Count);
        Assert.Equal(["fr-par.vpn.example.net"], names);

        Assert.False(VpnKillSwitch.TryParseServers("185.65.135.1, pas un serveur!", out _, out _, out string? error));
        Assert.Contains("pas", error);
        Assert.True(VpnKillSwitch.TryParseServers("", out var none, out _, out _));
        Assert.Empty(none);
    }
}
