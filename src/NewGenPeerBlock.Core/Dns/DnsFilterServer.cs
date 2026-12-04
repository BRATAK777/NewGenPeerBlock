using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;

namespace NewGenPeerBlock.Core.Dns;

/// <summary>
/// Le filtre DNS : un petit serveur DNS sur ce PC (127.0.0.1 et ::1, port 53), comme Pi-hole.
///
/// Windows lui envoie toutes ses requêtes (voir <see cref="WindowsDnsRedirect"/>). Pour chaque nom :
/// • listé (et pas en exception) : réponse « ce domaine n'existe pas », tout de suite ;
/// • sinon : la requête part telle quelle vers le vrai serveur DNS (celui de la box, 1.1.1.1…) et sa réponse revient.
///
/// UDP pour les requêtes ordinaires, TCP pour les grosses réponses (quand le serveur signale qu'une réponse
/// ne tient pas dans un paquet UDP, Windows recommence en TCP).
/// </summary>
public sealed class DnsFilterServer : IDisposable
{
    public const int DnsPort = 53;

    /// <summary>Temps laissé à un serveur DNS d'origine pour répondre avant d'essayer le suivant.</summary>
    public static readonly TimeSpan UpstreamTimeout = TimeSpan.FromSeconds(2);

    // Sous Windows, un paquet envoyé vers un port fermé fait échouer la réception suivante (« connexion
    // réinitialisée »), ce qui arrêterait le serveur à cause d'un seul client parti trop tôt : on désactive ce comportement.
    private const int SioUdpConnReset = unchecked((int)0x9800000C);

    private readonly IReadOnlyList<IPEndPoint> _listen;
    private readonly List<UdpClient> _udp = [];
    private readonly List<TcpListener> _tcp = [];
    private CancellationTokenSource? _cts;
    private volatile DomainMatcher _matcher = DomainMatcher.Empty;
    private volatile IReadOnlyList<IPEndPoint> _upstreams = [];
    private long _queries;
    private long _blocked;
    private long _encrypted;
    private long _encryptedFailures;
    private readonly Lazy<HttpClient> _doh = new(EncryptedDns.CreateClient);

    /// <param name="listen">Adresses d'écoute (par défaut 127.0.0.1:53 et [::1]:53 ; un autre port dans les tests).</param>
    public DnsFilterServer(IReadOnlyList<IPEndPoint>? listen = null)
    {
        _listen = listen ?? [new IPEndPoint(IPAddress.Loopback, DnsPort), new IPEndPoint(IPAddress.IPv6Loopback, DnsPort)];
    }

    public bool IsRunning => _cts is not null;

    /// <summary>Le serveur écoute aussi en IPv6 (::1) : on peut y envoyer les requêtes IPv6 de Windows.</summary>
    public bool ListensOnIpv6 { get; private set; }

    /// <summary>Les domaines à bloquer. Remplacé d'un coup quand les listes changent : effet immédiat.</summary>
    public DomainMatcher Matcher { get => _matcher; set => _matcher = value; }

    /// <summary>Les vrais serveurs DNS, essayés dans l'ordre.</summary>
    public IReadOnlyList<IPEndPoint> Upstreams { get => _upstreams; set => _upstreams = value; }

    public long Queries => Interlocked.Read(ref _queries);
    public long Blocked => Interlocked.Read(ref _blocked);

    /// <summary>
    /// Répondre « n'existe pas » au domaine témoin de Firefox (<see cref="EncryptedDns.FirefoxCanary"/>) : Firefox
    /// garde alors le DNS du système, donc le filtre, au lieu de son DNS chiffré automatique.
    /// </summary>
    public bool BlockFirefoxDoh { get; set; } = true;

    /// <summary>
    /// Poser les questions en DNS chiffré (DoH) à ce service plutôt qu'en clair au DNS de la box. Null : en clair.
    /// S'il ne répond pas, les serveurs habituels (<see cref="Upstreams"/>) prennent le relais, pour ne jamais couper Internet.
    /// </summary>
    public DnsProvider? EncryptedUpstream { get; set; }

    /// <summary>Questions envoyées en DoH, et celles qui ont dû repasser en clair (service injoignable).</summary>
    public long EncryptedQueries => Interlocked.Read(ref _encrypted);
    public long EncryptedFailures => Interlocked.Read(ref _encryptedFailures);

    /// <summary>Un nom vient d'être bloqué (appelé depuis un thread du serveur, pas celui de l'interface).</summary>
    public event Action<string>? DomainBlocked;

    /// <summary>Une réponse transmise contenait des adresses : (nom demandé, adresses). Sert à nommer les IP bloquées.</summary>
    public event Action<string, IReadOnlyList<IPAddress>>? Answered;

    /// <summary>
    /// Démarre l'écoute. Échoue si le port 53 de 127.0.0.1 est déjà pris par un autre programme
    /// (après quelques essais : au redémarrage en administrateur, l'ancienne copie de l'appli met un instant à le libérer).
    /// </summary>
    public void Start()
    {
        if (IsRunning) return;
        var cts = new CancellationTokenSource();
        try
        {
            foreach (var endpoint in _listen)
            {
                try
                {
                    var (udp, tcp) = Bind(endpoint);
                    _udp.Add(udp);
                    _tcp.Add(tcp);
                    _ = UdpLoopAsync(udp, cts.Token);
                    _ = TcpLoopAsync(tcp, cts.Token);
                    if (endpoint.AddressFamily == AddressFamily.InterNetworkV6) ListensOnIpv6 = true;
                }
                catch (SocketException) when (endpoint.AddressFamily == AddressFamily.InterNetworkV6)
                {
                    // IPv6 désactivé sur ce PC : l'IPv4 suffit.
                }
            }
        }
        catch
        {
            cts.Cancel();
            CloseSockets();
            throw;
        }
        _cts = cts;
    }

    private static (UdpClient, TcpListener) Bind(IPEndPoint endpoint)
    {
        for (int attempt = 1; ; attempt++)
        {
            UdpClient? udp = null;
            try
            {
                udp = new UdpClient(endpoint.AddressFamily);
                udp.Client.IOControl(SioUdpConnReset, [0, 0, 0, 0], null);
                udp.Client.Bind(endpoint);
                var tcp = new TcpListener(endpoint);
                tcp.Start();
                return (udp, tcp);
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AddressAlreadyInUse && attempt < 15)
            {
                udp?.Dispose();
                Thread.Sleep(200);
            }
            catch (SocketException ex) when (ex.SocketErrorCode == SocketError.AddressAlreadyInUse
                                             && endpoint.AddressFamily == AddressFamily.InterNetwork)
            {
                udp?.Dispose();
                throw new SocketException((int)SocketError.AddressAlreadyInUse,
                    $"Le port DNS ({endpoint}) est déjà utilisé par un autre programme (une autre copie de NewGenPeerBlock ?).");
            }
            catch
            {
                udp?.Dispose();
                throw;
            }
        }
    }

    public void Stop()
    {
        _cts?.Cancel();
        _cts = null;
        CloseSockets();
        ListensOnIpv6 = false;
    }

    private void CloseSockets()
    {
        foreach (var udp in _udp) udp.Dispose();
        foreach (var tcp in _tcp) tcp.Stop();
        _udp.Clear();
        _tcp.Clear();
    }

    public void Dispose() => Stop();

    // ---- Réception ----

    private async Task UdpLoopAsync(UdpClient udp, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            UdpReceiveResult received;
            try { received = await udp.ReceiveAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            catch (ObjectDisposedException) { return; }
            catch (SocketException) { continue; }
            _ = AnswerUdpAsync(udp, received.Buffer, received.RemoteEndPoint, ct);
        }
    }

    private async Task AnswerUdpAsync(UdpClient udp, byte[] query, IPEndPoint client, CancellationToken ct)
    {
        try
        {
            if (await AnswerAsync(query, viaTcp: false, ct).ConfigureAwait(false) is { } response)
                await udp.SendAsync(response, client, ct).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException or ObjectDisposedException)
        {
            // client parti, ou serveur arrêté
        }
    }

    private async Task TcpLoopAsync(TcpListener listener, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            TcpClient client;
            try { client = await listener.AcceptTcpClientAsync(ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
            catch (ObjectDisposedException) { return; }
            catch (SocketException) { continue; }
            _ = AnswerTcpAsync(client, ct);
        }
    }

    /// <summary>En TCP, chaque message est précédé de sa longueur sur 2 octets ; un client peut en envoyer plusieurs.</summary>
    private async Task AnswerTcpAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                var stream = client.GetStream();
                while (!ct.IsCancellationRequested)
                {
                    using var idle = CancellationTokenSource.CreateLinkedTokenSource(ct);
                    idle.CancelAfter(TimeSpan.FromSeconds(10));
                    byte[]? query = await ReadTcpMessageAsync(stream, idle.Token).ConfigureAwait(false);
                    if (query is null) return;
                    if (await AnswerAsync(query, viaTcp: true, ct).ConfigureAwait(false) is not { } response) return;
                    await WriteTcpMessageAsync(stream, response, ct).ConfigureAwait(false);
                }
            }
            catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or ObjectDisposedException)
            {
                // client parti ou inactif
            }
        }
    }

    // ---- Décision ----

    /// <summary>La réponse à envoyer au client, ou null s'il n'y a rien à répondre (message illisible et aucun serveur joignable).</summary>
    public async Task<byte[]?> AnswerAsync(byte[] query, bool viaTcp, CancellationToken ct)
    {
        Interlocked.Increment(ref _queries);
        bool understood = DnsMessage.TryReadQuestion(query, out string name, out _, out int questionEnd);
        if (understood && _matcher.IsBlocked(name))
        {
            Interlocked.Increment(ref _blocked);
            DomainBlocked?.Invoke(name);
            return DnsMessage.BuildBlockedResponse(query, questionEnd);
        }
        if (understood && BlockFirefoxDoh && EncryptedDns.IsCanary(name))
            return DnsMessage.BuildBlockedResponse(query, questionEnd);

        if (EncryptedUpstream is { } provider)
        {
            try
            {
                byte[] response = await EncryptedDns.QueryAsync(_doh.Value, provider, query, ct).ConfigureAwait(false);
                Interlocked.Increment(ref _encrypted);
                RaiseAnswered(response);
                return response;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested
                                       && ex is HttpRequestException or OperationCanceledException or IOException)
            {
                Interlocked.Increment(ref _encryptedFailures); // le DNS habituel prend le relais
            }
        }

        foreach (var upstream in _upstreams)
        {
            try
            {
                byte[] response = viaTcp
                    ? await ForwardTcpAsync(query, upstream, ct).ConfigureAwait(false)
                    : await ForwardUdpAsync(query, upstream, ct).ConfigureAwait(false);
                RaiseAnswered(response);
                return response;
            }
            catch (Exception ex) when (!ct.IsCancellationRequested
                                       && ex is SocketException or OperationCanceledException or IOException)
            {
                // serveur muet ou injoignable : le suivant
            }
        }
        return understood ? DnsMessage.BuildFailureResponse(query, questionEnd) : null;
    }

    private void RaiseAnswered(byte[] response)
    {
        if (Answered is { } answered && DnsMessage.TryReadAnswers(response, out string name, out var addresses) && addresses.Count > 0)
            answered(name, addresses);
    }

    private static async Task<byte[]> ForwardUdpAsync(byte[] query, IPEndPoint upstream, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(UpstreamTimeout);
        using var udp = new UdpClient(upstream.AddressFamily);
        udp.Client.IOControl(SioUdpConnReset, [0, 0, 0, 0], null);
        await udp.SendAsync(query, upstream, timeout.Token).ConfigureAwait(false);
        while (true)
        {
            var received = await udp.ReceiveAsync(timeout.Token).ConfigureAwait(false);
            // Même identifiant que la question, et venant du bon serveur : c'est notre réponse.
            if (received.Buffer.Length >= DnsMessage.HeaderLength && received.Buffer[0] == query[0] && received.Buffer[1] == query[1]
                && received.RemoteEndPoint.Address.Equals(upstream.Address))
                return received.Buffer;
        }
    }

    private static async Task<byte[]> ForwardTcpAsync(byte[] query, IPEndPoint upstream, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(UpstreamTimeout * 2);
        using var tcp = new TcpClient(upstream.AddressFamily);
        await tcp.ConnectAsync(upstream, timeout.Token).ConfigureAwait(false);
        var stream = tcp.GetStream();
        await WriteTcpMessageAsync(stream, query, timeout.Token).ConfigureAwait(false);
        return await ReadTcpMessageAsync(stream, timeout.Token).ConfigureAwait(false)
               ?? throw new IOException("Le serveur DNS a fermé la connexion.");
    }

    private static async Task<byte[]?> ReadTcpMessageAsync(Stream stream, CancellationToken ct)
    {
        byte[] lengthBytes = new byte[2];
        if (await stream.ReadAtLeastAsync(lengthBytes, 2, throwOnEndOfStream: false, ct).ConfigureAwait(false) < 2) return null;
        int length = BinaryPrimitives.ReadUInt16BigEndian(lengthBytes);
        byte[] message = new byte[length];
        await stream.ReadExactlyAsync(message, ct).ConfigureAwait(false);
        return message;
    }

    private static async Task WriteTcpMessageAsync(Stream stream, byte[] message, CancellationToken ct)
    {
        byte[] framed = new byte[message.Length + 2];
        BinaryPrimitives.WriteUInt16BigEndian(framed, (ushort)message.Length);
        message.CopyTo(framed, 2);
        await stream.WriteAsync(framed, ct).ConfigureAwait(false);
    }
}
