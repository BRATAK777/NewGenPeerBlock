using System.Globalization;
using System.Text;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Core.Firewall;

/// <summary>Un paquet refusé par le pare-feu Windows, d'après une ligne de <c>pfirewall.log</c>.</summary>
/// <param name="Outgoing">Envoyé par ce PC (sortant), sinon reçu (entrant).</param>
/// <param name="Remote">L'autre machine : destination d'un paquet sortant, source d'un paquet entrant.</param>
/// <param name="ProcessId">Le programme concerné (colonne « pid », Windows 11), si connu.</param>
public sealed record DroppedPacket(DateTime Time, string Protocol, bool Outgoing,
    NetAddress Remote, int? RemotePort, NetAddress Local, int? LocalPort, int? ProcessId);

/// <summary>
/// Lit le journal du pare-feu Windows. Le format est décrit par la ligne d'en-tête du fichier :
/// <code>#Fields: date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info path pid</code>
/// puis une ligne par paquet : <c>2026-12-04 05:40:01 DROP UDP 192.168.1.10 1.2.3.4 51234 53 0 - - - - - - - SEND 1234</c>.
/// Les colonnes sont retrouvées par leur nom : une version de Windows sans « pid » marche aussi.
/// </summary>
public static class FirewallLogParser
{
    /// <summary>Colonnes de Windows 10 et 11 si l'en-tête n'a pas été lu.</summary>
    public static readonly string[] DefaultFields =
        ["date", "time", "action", "protocol", "src-ip", "dst-ip", "src-port", "dst-port", "size",
         "tcpflags", "tcpsyn", "tcpack", "tcpwin", "icmptype", "icmpcode", "info", "path", "pid"];

    /// <summary>« #Fields: date time … » → les noms des colonnes, sinon null.</summary>
    public static string[]? ReadFields(string line) =>
        line.StartsWith("#Fields:", StringComparison.OrdinalIgnoreCase)
            ? line[8..].Split(' ', StringSplitOptions.RemoveEmptyEntries)
            : null;

    /// <summary>Une ligne « DROP » du journal. Les autres (ALLOW, commentaires, lignes coupées) sont ignorées.</summary>
    public static bool TryParse(string line, string[] fields, out DroppedPacket packet)
    {
        packet = null!;
        if (line.Length == 0 || line[0] == '#') return false;
        string[] values = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        string? Get(string name)
        {
            int i = Array.IndexOf(fields, name);
            return i >= 0 && i < values.Length && values[i] != "-" ? values[i] : null;
        }

        if (!string.Equals(Get("action"), "DROP", StringComparison.OrdinalIgnoreCase)) return false;
        if (!DateTime.TryParseExact($"{Get("date")} {Get("time")}", "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture,
                DateTimeStyles.AssumeLocal, out var time))
            return false;
        if (!NetAddress.TryParse(Get("src-ip"), out var source) || !NetAddress.TryParse(Get("dst-ip"), out var destination))
            return false;

        // « path » vaut SEND (sortant) ou RECEIVE (entrant). Absent sur les vieux Windows : on suppose sortant.
        bool outgoing = !string.Equals(Get("path"), "RECEIVE", StringComparison.OrdinalIgnoreCase);
        int? srcPort = Number(Get("src-port")), dstPort = Number(Get("dst-port"));
        packet = new DroppedPacket(time, Get("protocol") ?? "?", outgoing,
            Remote: outgoing ? destination : source, RemotePort: outgoing ? dstPort : srcPort,
            Local: outgoing ? source : destination, LocalPort: outgoing ? srcPort : dstPort,
            ProcessId: Number(Get("pid")));
        return true;
    }

    private static int? Number(string? value) =>
        int.TryParse(value, NumberStyles.None, CultureInfo.InvariantCulture, out int n) ? n : null;
}

/// <summary>
/// Suit le journal du pare-feu comme <c>tail -f</c> : chaque appel à <see cref="ReadNew"/> renvoie les lignes
/// ajoutées depuis l'appel précédent. Quand Windows recommence le fichier (il le renomme en .old une fois plein),
/// on repart du début. Le fichier est ouvert en lecture partagée : le pare-feu continue d'écrire dedans.
/// La lecture du journal demande les droits administrateur.
/// </summary>
public sealed class FirewallLogReader
{
    /// <summary>Au premier appel, on ne relit que la fin du fichier (les paquets les plus récents).</summary>
    public const int InitialTail = 256 * 1024;

    private readonly string _path;
    private string[] _fields = FirewallLogParser.DefaultFields;
    private long _position = -1;
    private string _partial = "";
    private bool _skipFirstLine;

    public FirewallLogReader(string path) => _path = path;

    public string Path => _path;

    public IReadOnlyList<DroppedPacket> ReadNew()
    {
        if (!File.Exists(_path)) return [];
        using var stream = new FileStream(_path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

        if (_position < 0 || stream.Length < _position)
        {
            ReadHeader(stream);
            _position = _position < 0 ? Math.Max(0, stream.Length - InitialTail) : 0;
            _skipFirstLine = _position > 0; // on tombe au milieu d'une ligne
            _partial = "";
        }
        if (stream.Length == _position) return [];

        stream.Position = _position;
        using var reader = new StreamReader(stream, Encoding.ASCII, detectEncodingFromByteOrderMarks: false, leaveOpen: true);
        string text = _partial + reader.ReadToEnd();
        _position = stream.Position; // jusqu'où on a lu (le pare-feu a pu écrire entre-temps)

        // La dernière ligne peut être en cours d'écriture : gardée pour la prochaine fois.
        int lastNewline = text.LastIndexOf('\n');
        _partial = lastNewline < 0 ? text : text[(lastNewline + 1)..];
        if (lastNewline < 0) return [];

        var packets = new List<DroppedPacket>();
        foreach (string raw in text[..lastNewline].Split('\n'))
        {
            string line = raw.TrimEnd('\r');
            if (_skipFirstLine) { _skipFirstLine = false; continue; }
            if (FirewallLogParser.ReadFields(line) is { } fields) _fields = fields;
            else if (FirewallLogParser.TryParse(line, _fields, out var packet)) packets.Add(packet);
        }
        return packets;
    }

    /// <summary>L'en-tête (#Fields) est au début du fichier, même si on commence la lecture plus loin.</summary>
    private void ReadHeader(FileStream stream)
    {
        stream.Position = 0;
        var buffer = new byte[Math.Min(2048, stream.Length)];
        int read = stream.Read(buffer, 0, buffer.Length);
        foreach (string line in Encoding.ASCII.GetString(buffer, 0, read).Split('\n'))
            if (FirewallLogParser.ReadFields(line.TrimEnd('\r')) is { } fields) _fields = fields;
    }
}
