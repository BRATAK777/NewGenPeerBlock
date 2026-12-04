using NewGenPeerBlock.Core.Firewall;
using NewGenPeerBlock.Core.Settings;

namespace NewGenPeerBlock.Tests;

public class AllowedPortsTests
{
    [Fact]
    public void Complement_of_web_ports_blocks_everything_else()
    {
        var web = AllowedPorts.WebTcp.Select(p => new PortRange(p, p)).ToList();
        Assert.Equal("1-79,81-442,444-65535", AllowedPorts.Complement(web));
    }

    [Fact]
    public void Complement_handles_edges_and_full_range()
    {
        Assert.Equal("2-65534", AllowedPorts.Complement([new(1, 1), new(65535, 65535)]));
        Assert.Equal("", AllowedPorts.Complement([new(1, 65535)])); // tout autorisé : rien à bloquer
        Assert.Equal("1-65535", AllowedPorts.Complement([]));
    }

    [Fact]
    public void Parse_accepts_lists_and_ranges_and_merges_them()
    {
        Assert.True(AllowedPorts.TryParse("27015; 3074-3075 3076", out var ranges, out _));
        var ports = new AllowedPorts(ranges, []);
        Assert.Equal("3074-3076, 27015", string.Join(", ", ports.Tcp)); // 3074-3075 et 3076 se touchent
    }

    [Theory]
    [InlineData("80-")]
    [InlineData("abc")]
    [InlineData("0")]
    [InlineData("70000")]
    [InlineData("500-400")]
    public void Parse_rejects_invalid_ports(string text)
    {
        Assert.False(AllowedPorts.TryParse(text, out _, out string? error));
        Assert.NotNull(error);
    }

    [Fact]
    public void Settings_give_web_temporarily_then_nothing()
    {
        var now = new DateTime(2026, 12, 4, 14, 0, 0);
        var settings = new AppSettings { AllowWebUntil = now.AddMinutes(15) };
        var during = AllowedPorts.FromSettings(settings, now);
        Assert.Equal("TCP 80, 443 · UDP 443", during.Describe());

        var after = AllowedPorts.FromSettings(settings, now.AddMinutes(16));
        Assert.True(after.IsEmpty);
        Assert.Equal("", after.Signature);
    }

    [Fact]
    public void Custom_ports_apply_to_tcp_and_udp()
    {
        var settings = new AppSettings { AllowFtp = true, CustomAllowedPorts = "27015" };
        var ports = AllowedPorts.FromSettings(settings, DateTime.Now);
        Assert.Equal("21, 27015", string.Join(", ", ports.Tcp));
        Assert.Equal("27015", string.Join(", ", ports.Udp));
    }

    [Fact]
    public void Update_interval_zero_means_manual_only()
    {
        var now = DateTime.Now;
        var manual = new AppSettings { UpdateIntervalHours = 0 };
        Assert.False(manual.IsOutdated(now.AddDays(-30), now));
        Assert.True(manual.IsOutdated(null, now)); // jamais téléchargée : on la télécharge quand même

        var daily = new AppSettings { UpdateIntervalHours = 24 };
        Assert.False(daily.IsOutdated(now.AddHours(-23), now));
        Assert.True(daily.IsOutdated(now.AddHours(-25), now));
    }
}
