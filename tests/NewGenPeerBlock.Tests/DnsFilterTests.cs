using System.Net;
using System.Net.Sockets;
using NewGenPeerBlock.Core.Dns;

namespace NewGenPeerBlock.Tests;

public class DnsMessageTests
{
    /// <summary>Une requête DNS « A » pour <paramref name="name"/>, comme celle qu'envoie Windows.</summary>
    internal static byte[] Query(string name, ushort id = 0x1234, ushort type = 1)
    {
        var bytes = new List<byte> { (byte)(id >> 8), (byte)id, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0 }; // récursion demandée, 1 question
        foreach (string label in name.Split('.'))
        {
            bytes.Add((byte)label.Length);
            bytes.AddRange(label.Select(c => (byte)c));
        }
        bytes.AddRange([0, (byte)(type >> 8), (byte)type, 0, 1]);
        return [.. bytes];
    }

    [Fact]
    public void Reads_the_name_in_lowercase()
    {
        Assert.True(DnsMessage.TryReadQuestion(Query("Login.Evil.COM", type: 28), out string name, out ushort type, out int end));
        Assert.Equal("login.evil.com", name);
        Assert.Equal(28, type);
        Assert.Equal(Query("Login.Evil.COM").Length, end);
    }

    [Fact]
    public void Refuses_responses_and_broken_messages()
    {
        byte[] response = Query("a.com");
        response[2] |= 0x80;
        Assert.False(DnsMessage.TryReadQuestion(response, out _, out _, out _));
        Assert.False(DnsMessage.TryReadQuestion(Query("a.com")[..14], out _, out _, out _)); // coupé au milieu du nom
        Assert.False(DnsMessage.TryReadQuestion(new byte[5], out _, out _, out _));
    }

    [Fact]
    public void Blocked_response_is_nxdomain_with_same_id_and_question()
    {
        byte[] query = Query("evil.com", id: 0xBEEF);
        DnsMessage.TryReadQuestion(query, out _, out _, out int end);
        byte[] response = DnsMessage.BuildBlockedResponse(query, end);

        Assert.Equal(0xBE, response[0]);
        Assert.Equal(0xEF, response[1]);
        Assert.True((response[2] & 0x80) != 0); // c'est une réponse
        Assert.Equal(3, response[3] & 0x0F);    // NXDOMAIN : « ce domaine n'existe pas »
        Assert.Equal(query[12..], response[12..]);
        Assert.All(response[6..12], b => Assert.Equal(0, b));
    }
}

public class DomainMatcherTests
{
    [Fact]
    public void Blocks_subdomains_but_respects_exceptions()
    {
        var matcher = new DomainMatcher(["evil.com", "ads.example"], exceptions: ["safe.evil.com"]);

        Assert.True(matcher.IsBlocked("evil.com"));
        Assert.True(matcher.IsBlocked("login.evil.com"));
        Assert.False(matcher.IsBlocked("safe.evil.com"));
        Assert.False(matcher.IsBlocked("cdn.safe.evil.com"));
        Assert.False(matcher.IsBlocked("notevil.com"));
        Assert.False(matcher.IsBlocked("example"));
        Assert.False(matcher.IsBlocked(""));
    }
}

/// <summary>Le vrai serveur, sur des ports libres de 127.0.0.1, avec un faux « serveur DNS d'origine ».</summary>
public sealed class DnsFilterServerTests : IDisposable
{
    private readonly UdpClient _fakeUpstream = new(new IPEndPoint(IPAddress.Loopback, 0));
    private readonly DnsFilterServer _server;
    private readonly IPEndPoint _serverEndpoint;
    private readonly CancellationTokenSource _cts = new(TimeSpan.FromSeconds(10));

    public DnsFilterServerTests()
    {
        // Port libre choisi par le système, puis libéré pour le serveur.
        using (var probe = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)))
            _serverEndpoint = (IPEndPoint)probe.Client.LocalEndPoint!;
        _server = new DnsFilterServer([_serverEndpoint])
        {
            Upstreams = [(IPEndPoint)_fakeUpstream.Client.LocalEndPoint!],
            Matcher = new DomainMatcher(["evil.com"], []),
        };
        _server.Start();

        // Le faux serveur d'origine répond à tout avec le drapeau « réponse » et le code 0 (trouvé).
        _ = Task.Run(async () =>
        {
            while (!_cts.IsCancellationRequested)
            {
                var received = await _fakeUpstream.ReceiveAsync(_cts.Token);
                byte[] answer = received.Buffer.ToArray();
                answer[2] |= 0x80;
                await _fakeUpstream.SendAsync(answer, received.RemoteEndPoint, _cts.Token);
            }
        });
    }

    private async Task<byte[]> AskAsync(string name)
    {
        using var client = new UdpClient(AddressFamily.InterNetwork);
        await client.SendAsync(DnsMessageTests.Query(name), _serverEndpoint, _cts.Token);
        return (await client.ReceiveAsync(_cts.Token)).Buffer;
    }

    [Fact]
    public async Task Blocked_name_gets_nxdomain_without_asking_upstream()
    {
        string? announced = null;
        _server.DomainBlocked += name => announced = name;

        byte[] response = await AskAsync("www.evil.com");

        Assert.Equal(3, response[3] & 0x0F);
        Assert.Equal("www.evil.com", announced);
        Assert.Equal(1, _server.Blocked);
    }

    [Fact]
    public async Task Other_names_are_forwarded_to_the_real_server()
    {
        byte[] response = await AskAsync("github.com");

        Assert.True((response[2] & 0x80) != 0);
        Assert.Equal(0, response[3] & 0x0F);
        Assert.Equal(0, _server.Blocked);
    }

    [Fact]
    public async Task New_lists_apply_immediately()
    {
        _server.Matcher = new DomainMatcher(["github.com"], []);
        Assert.Equal(3, (await AskAsync("github.com"))[3] & 0x0F);
    }

    [Fact]
    public async Task Dead_upstream_gives_servfail_so_windows_tries_the_next_server()
    {
        using var dead = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0)); // ne répond jamais
        _server.Upstreams = [(IPEndPoint)dead.Client.LocalEndPoint!];

        byte[] response = await AskAsync("github.com");

        Assert.Equal(2, response[3] & 0x0F);
    }

    public void Dispose()
    {
        _cts.Cancel();
        _server.Dispose();
        _fakeUpstream.Dispose();
    }
}
