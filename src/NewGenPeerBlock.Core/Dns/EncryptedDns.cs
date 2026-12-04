using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Core.Dns;

/// <summary>Un service public de DNS chiffré : son nom, l'adresse DoH, et les IP de ses serveurs.</summary>
/// <param name="Id">Identifiant enregistré dans les réglages (« cloudflare »).</param>
/// <param name="CanUpstream">Proposé comme serveur du filtre (sinon : seulement reconnu, pour la détection).</param>
public sealed record DnsProvider(string Id, string Name, string Host, IReadOnlyList<string> Addresses, bool CanUpstream = true)
{
    public Uri DohUri => new($"https://{Host}/dns-query");
}

/// <summary>
/// Le DNS chiffré (DoH : DNS dans HTTPS, RFC 8484 ; DoT : DNS dans TLS, port 853), dans les deux sens.
///
/// 1. <b>Contournement du filtre.</b> Un navigateur réglé en « DNS sécurisé » envoie ses questions directement à
///    Cloudflare ou Google en HTTPS : elles ne passent plus par le filtre DNS, qui ne peut plus rien bloquer.
///    <see cref="Identify"/> reconnaît ces connexions ; et le filtre répond « n'existe pas » à
///    <see cref="FirefoxCanary"/>, le domaine témoin par lequel Firefox désactive de lui-même son DNS chiffré
///    automatique (mécanisme officiel de Mozilla, prévu pour les réseaux qui filtrent).
/// 2. <b>Vers l'extérieur.</b> Le filtre peut lui-même poser ses questions en DoH (<see cref="QueryAsync"/>) :
///    le fournisseur d'accès ne voit plus les noms de domaines demandés.
/// </summary>
public static class EncryptedDns
{
    /// <summary>Le domaine témoin de Firefox : s'il « n'existe pas », Firefox garde le DNS du système.</summary>
    public const string FirefoxCanary = "use-application-dns.net";

    /// <summary>Port du DNS sur TLS (DoT) : toute connexion vers lui est du DNS chiffré.</summary>
    public const int DotPort = 853;

    private const int RcodeRefused = 5;

    public static IReadOnlyList<DnsProvider> Providers { get; } =
    [
        new("cloudflare", "Cloudflare (1.1.1.1)", "cloudflare-dns.com", ["1.1.1.1", "1.0.0.1", "2606:4700:4700::1111", "2606:4700:4700::1001"]),
        new("mullvad", "Mullvad DNS (sans journal)", "dns.mullvad.net", ["194.242.2.2", "2a07:e340::2"]),
        new("google", "Google (8.8.8.8)", "dns.google", ["8.8.8.8", "8.8.4.4", "2001:4860:4860::8888", "2001:4860:4860::8844"]),
        new("adguard", "AdGuard DNS (bloque les publicités)", "dns.adguard-dns.com", ["94.140.14.14", "94.140.15.15", "2a10:50c0::ad1:ff", "2a10:50c0::ad2:ff"]),
        // Quad9 refuse les requêtes venant de France (réponse REFUSED, motif « French legal constraints ») :
        // reconnu pour la détection, pas proposé comme serveur.
        new("quad9", "Quad9 (9.9.9.9)", "dns.quad9.net", ["9.9.9.9", "149.112.112.112", "2620:fe::fe", "2620:fe::9"], CanUpstream: false),
        new("opendns", "OpenDNS (Cisco)", "doh.opendns.com", ["208.67.222.222", "208.67.220.220", "2620:119:35::35", "2620:119:53::53"], CanUpstream: false),
        new("nextdns", "NextDNS", "dns.nextdns.io", ["45.90.28.0", "45.90.30.0", "2a07:a8c0::", "2a07:a8c1::"], CanUpstream: false),
        new("cleanbrowsing", "CleanBrowsing", "doh.cleanbrowsing.org", ["185.228.168.168", "185.228.169.168"], CanUpstream: false),
    ];

    private static readonly Dictionary<NetAddress, DnsProvider> ByAddress = Providers
        .SelectMany(p => p.Addresses.Select(a => (Address: NetAddress.TryParse(a, out var n) ? n : (NetAddress?)null, Provider: p)))
        .Where(x => x.Address is not null)
        .GroupBy(x => x.Address!.Value)
        .ToDictionary(g => g.Key, g => g.First().Provider);

    public static DnsProvider? Find(string id) => Providers.FirstOrDefault(p => p.Id == id);

    /// <summary>
    /// Cette connexion est-elle du DNS chiffré ? Renvoie un libellé (« Cloudflare (1.1.1.1), DNS sur HTTPS »), sinon null.
    /// Le HTTPS vers un serveur connu, ou n'importe quoi sur le port 853. (Un service DoH inconnu, ou le DoH en
    /// QUIC sur UDP, passe inaperçu : la détection est une alerte, pas une garantie.)
    /// </summary>
    public static string? Identify(NetAddress remote, int remotePort)
    {
        if (remotePort == DotPort)
            return ByAddress.TryGetValue(remote, out var dot) ? $"{dot.Name}, DNS sur TLS" : "DNS sur TLS (port 853)";
        if (remotePort == 443 && ByAddress.TryGetValue(remote, out var doh))
            return $"{doh.Name}, DNS sur HTTPS";
        return null;
    }

    /// <summary>Le domaine témoin de Firefox, ou un sous-domaine ?</summary>
    public static bool IsCanary(string name)
    {
        name = name.TrimEnd('.');
        return name.Equals(FirefoxCanary, StringComparison.OrdinalIgnoreCase)
               || name.EndsWith("." + FirefoxCanary, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// Un client HTTP pour le DoH qui se connecte directement aux IP du fournisseur, sans demander au DNS de Windows
    /// où est « cloudflare-dns.com » : sinon la question passerait par le filtre, qui la reposerait en DoH… en boucle.
    /// Le nom reste utilisé pour TLS, donc le certificat est vérifié normalement.
    /// </summary>
    public static HttpClient CreateClient()
    {
        var handler = new SocketsHttpHandler
        {
            PooledConnectionIdleTimeout = TimeSpan.FromMinutes(2), // une connexion gardée ouverte : réponses en quelques ms
            ConnectTimeout = TimeSpan.FromSeconds(3),
            ConnectCallback = async (context, ct) =>
            {
                var provider = Providers.FirstOrDefault(p => p.Host.Equals(context.DnsEndPoint.Host, StringComparison.OrdinalIgnoreCase))
                    ?? throw new HttpRequestException($"{context.DnsEndPoint.Host} n'est pas un service DNS connu.");
                Exception? last = null;
                foreach (string ip in provider.Addresses)
                {
                    var address = IPAddress.Parse(ip);
                    if (address.AddressFamily == AddressFamily.InterNetworkV6 && !Socket.OSSupportsIPv6) continue;
                    var socket = new Socket(address.AddressFamily, SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
                    try
                    {
                        await socket.ConnectAsync(new IPEndPoint(address, context.DnsEndPoint.Port), ct).ConfigureAwait(false);
                        return new NetworkStream(socket, ownsSocket: true);
                    }
                    catch (SocketException ex)
                    {
                        socket.Dispose();
                        last = ex;
                    }
                }
                throw new HttpRequestException($"{provider.Name} injoignable.", last);
            },
        };
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(4) };
    }

    /// <summary>Pose une question DNS (message binaire, tel que reçu du client) en DoH, méthode POST de la RFC 8484.</summary>
    public static async Task<byte[]> QueryAsync(HttpClient http, DnsProvider provider, byte[] query, CancellationToken ct)
    {
        using var content = new ByteArrayContent(query);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
        using var request = new HttpRequestMessage(HttpMethod.Post, provider.DohUri) { Content = content, Version = HttpVersion.Version20 };
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));
        using var response = await http.SendAsync(request, ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        byte[] answer = await response.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
        if (answer.Length < 12 || answer[0] != query[0] || answer[1] != query[1])
            throw new IOException("Réponse DoH illisible.");
        // REFUSED : le service ne veut pas répondre (pays, quota). Ce n'est pas « ce domaine n'existe pas » :
        // on passe au DNS habituel plutôt que de laisser l'utilisateur sans réponse.
        if ((answer[3] & 0x0F) == RcodeRefused)
            throw new IOException($"{provider.Name} refuse de répondre.");
        return answer;
    }
}
