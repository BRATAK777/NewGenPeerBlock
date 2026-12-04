using System.Globalization;
using System.Text;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Core.Monitoring;

/// <summary>Une connexion vers une IP listée, telle qu'elle apparaît dans le journal.</summary>
public sealed record Detection(
    DateTime Time,
    string Lists,
    string ProcessName,
    int ProcessId,
    string Source,
    string Destination,
    string Protocol,
    string Action)
{
    /// <summary>L'adresse distante seule, sans le port (pour la liste blanche au clic droit).</summary>
    public string RemoteIp { get; init; } = "";

    /// <summary>Le nom de domaine de la destination s'il est connu (« www.fbi.gov », « ≈ …cloudfront.net » par DNS inverse).</summary>
    public string Domain { get; init; } = "";
}

/// <summary>
/// Journal des détections, gardé en mémoire et ajouté à un fichier CSV
/// (ouvrable dans Excel pour l'historique). Une même connexion
/// processus → IP n'est journalisée qu'une fois par session.
/// </summary>
public sealed class DetectionLog
{
    private readonly string _filePath;
    private readonly HashSet<(int Pid, NetAddress Remote, int Port)> _alreadyLogged = [];

    public DetectionLog(string filePath)
    {
        _filePath = filePath;
        Directory.CreateDirectory(Path.GetDirectoryName(filePath)!);
    }

    /// <summary>Renvoie la détection si elle est nouvelle, null si elle a déjà été journalisée.</summary>
    public Detection? Record(TcpConnectionInfo connection, IEnumerable<string> listNames, bool blockingActive)
    {
        if (!_alreadyLogged.Add((connection.ProcessId, connection.RemoteAddress, connection.RemotePort)))
            return null;

        var detection = new Detection(
            DateTime.Now,
            string.Join(", ", listNames),
            connection.ProcessName,
            connection.ProcessId,
            connection.LocalAddress.WithPort(connection.LocalPort),
            connection.RemoteAddress.WithPort(connection.RemotePort),
            "TCP",
            blockingActive ? "Bloquée" : "Détectée")
        {
            RemoteIp = connection.RemoteAddress.ToString(),
        };

        AppendToFile(detection);
        return detection;
    }

    private void AppendToFile(Detection d)
    {
        bool newFile = !File.Exists(_filePath);
        var sb = new StringBuilder();
        if (newFile) sb.AppendLine("Date;Listes;Processus;PID;Source;Destination;Protocole;Action");
        sb.AppendLine(string.Join(';',
            d.Time.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture),
            Csv(d.Lists), Csv(d.ProcessName), d.ProcessId, d.Source, d.Destination, d.Protocol, d.Action));

        try
        {
            File.AppendAllText(_filePath, sb.ToString(), Encoding.UTF8);
        }
        catch (IOException)
        {
            // Fichier ouvert dans Excel par exemple : on garde la détection en mémoire.
        }
    }

    /// <summary>
    /// Efface du fichier les détections d'avant <paramref name="cutoff"/> (réglage « Garder l'historique »).
    /// Les lignes sans date lisible sont gardées. Renvoie le nombre de lignes effacées ; 0 si le fichier est
    /// absent ou ouvert ailleurs (Excel) : on réessaiera plus tard.
    /// </summary>
    public static int Prune(string filePath, DateTime cutoff)
    {
        try
        {
            if (!File.Exists(filePath)) return 0;
            var lines = File.ReadAllLines(filePath, Encoding.UTF8);
            var kept = new List<string>(lines.Length);
            for (int i = 0; i < lines.Length; i++)
            {
                bool old = i > 0 // l'en-tête reste
                           && lines[i].Length >= 19
                           && DateTime.TryParseExact(lines[i][..19], "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var time)
                           && time < cutoff;
                if (!old) kept.Add(lines[i]);
            }
            int removed = lines.Length - kept.Count;
            if (removed > 0) File.WriteAllLines(filePath, kept, Encoding.UTF8);
            return removed;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return 0;
        }
    }

    private static string Csv(string value) =>
        value.Contains(';') || value.Contains('"') ? $"\"{value.Replace("\"", "\"\"")}\"" : value;
}
