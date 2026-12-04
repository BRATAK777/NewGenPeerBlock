using System.Runtime.InteropServices;
using System.Text;

namespace NewGenPeerBlock.Core.Dns;

/// <summary>
/// Bloque des noms de domaine avec le fichier hosts de Windows
/// (C:\Windows\System32\drivers\etc\hosts) : chaque domaine est redirigé vers
/// 0.0.0.0, une adresse qui ne mène nulle part, donc la connexion échoue tout de suite.
///
/// Tout ce qu'on écrit se trouve entre deux lignes repères : on ne touche jamais
/// au reste du fichier, et "Désactiver" le remet exactement comme avant.
/// Une copie de sauvegarde est faite avant la toute première modification.
/// Écrire dans ce fichier demande les droits administrateur.
/// </summary>
public sealed class HostsFileBlocker
{
    public const string BeginMarker = "# >>> NewGenPeerBlock : domaines bloqués (section gérée automatiquement, ne pas modifier)";
    public const string EndMarker = "# <<< NewGenPeerBlock";

    private readonly string _hostsPath;
    private readonly string _backupPath;
    private readonly bool _allowRebootFallback;
    private readonly TimeSpan _retryDelay;

    /// <param name="allowRebootFallback">
    /// Fichier verrouillé trop longtemps : demander à Windows de le remplacer au prochain démarrage
    /// (droits administrateur nécessaires ; désactivé dans les tests).
    /// </param>
    /// <param name="retryDelay">Pause entre deux essais (250 ms ; plus court dans les tests).</param>
    public HostsFileBlocker(string? hostsPath = null, string? backupPath = null,
                            bool allowRebootFallback = true, TimeSpan? retryDelay = null)
    {
        _hostsPath = hostsPath ?? DefaultHostsPath;
        _backupPath = backupPath ?? Path.Combine(Path.GetDirectoryName(_hostsPath)!, "hosts.ngpb-backup");
        _allowRebootFallback = allowRebootFallback;
        _retryDelay = retryDelay ?? TimeSpan.FromMilliseconds(250);
    }

    /// <summary>
    /// Vrai si la dernière écriture n'a pas pu se faire tout de suite (fichier verrouillé par Windows) :
    /// elle se fera au prochain redémarrage du PC.
    /// </summary>
    public bool LastWriteDeferred { get; private set; }

    /// <summary>Une modification attend le prochain redémarrage.</summary>
    public bool HasPendingWrite => File.Exists(PendingPath);

    /// <summary>Le nouveau contenu, préparé à côté du fichier hosts, avant de prendre sa place.</summary>
    private string TempPath => _hostsPath + ".ngpb-new";

    /// <summary>Le contenu qui remplacera le fichier hosts au prochain démarrage (s'il était verrouillé).</summary>
    private string PendingPath => _hostsPath + ".ngpb-pending";

    public static string DefaultHostsPath => Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts");

    /// <summary>Remplace notre section par les domaines donnés. Renvoie le nombre de domaines écrits.</summary>
    public int Apply(IReadOnlyCollection<string> domains, bool flushDns = true)
    {
        lock (WriteLock) return ApplyLocked(domains, flushDns);
    }

    private int ApplyLocked(IReadOnlyCollection<string> domains, bool flushDns)
    {
        string original = ReadHosts();
        if (!File.Exists(_backupPath))
        {
            Directory.CreateDirectory(Path.GetDirectoryName(_backupPath)!);
            File.WriteAllText(_backupPath, original, Utf8NoBom);
        }

        var sb = new StringBuilder(RemoveSection(original).TrimEnd('\r', '\n'));
        sb.Append("\r\n\r\n").Append(BeginMarker).Append("\r\n");
        sb.Append($"# {domains.Count:N0} domaines · généré le {DateTime.Now:dd/MM/yyyy HH:mm}\r\n");
        foreach (string domain in domains) sb.Append("0.0.0.0 ").Append(domain).Append("\r\n");
        sb.Append(EndMarker).Append("\r\n");

        // Mêmes domaines qu'avant (on réapplique le même profil) : on ne touche pas au fichier.
        // Chaque écriture fait relire et analyser tout le fichier (plusieurs Mo) par Windows et l'antivirus,
        // qui le verrouillent pendant ce temps.
        if (SameDomains(original, domains)) return domains.Count;

        Write(sb.ToString());
        if (flushDns) FlushDnsCache();
        return domains.Count;
    }

    /// <summary>Retire notre section. Renvoie le nombre de domaines qui étaient bloqués.</summary>
    public int RemoveAll(bool flushDns = true)
    {
        lock (WriteLock) return RemoveAllLocked(flushDns);
    }

    private int RemoveAllLocked(bool flushDns)
    {
        string original = ReadHosts();
        int count = CountEntries(original);
        if (!original.Contains(BeginMarker)) return 0;

        string cleaned = RemoveSection(original).TrimEnd('\r', '\n') + "\r\n";
        Write(cleaned);
        if (flushDns) FlushDnsCache();
        return count;
    }

    /// <summary>Notre section contient déjà exactement ces domaines, dans cet ordre.</summary>
    private static bool SameDomains(string text, IReadOnlyCollection<string> domains)
    {
        int begin = text.IndexOf(BeginMarker, StringComparison.Ordinal);
        if (begin < 0) return false;
        int end = text.IndexOf(EndMarker, begin, StringComparison.Ordinal);
        if (end < 0) return false;
        var current = text[begin..end].Split('\n')
            .Where(l => l.StartsWith("0.0.0.0 ", StringComparison.Ordinal))
            .Select(l => l[8..].TrimEnd('\r'));
        return current.SequenceEqual(domains);
    }

    /// <summary>Nombre de domaines dans notre section (lecture possible sans droits admin).</summary>
    public int CountEntries() => CountEntries(ReadHosts());

    private static int CountEntries(string text)
    {
        int begin = text.IndexOf(BeginMarker, StringComparison.Ordinal);
        if (begin < 0) return 0;
        int end = text.IndexOf(EndMarker, begin, StringComparison.Ordinal);
        string section = end < 0 ? text[begin..] : text[begin..end];
        return section.Split('\n').Count(l => l.StartsWith("0.0.0.0 ", StringComparison.Ordinal));
    }

    /// <summary>Le texte sans notre section (ni la ligne vide qui la précède).</summary>
    public static string RemoveSection(string text)
    {
        int begin = text.IndexOf(BeginMarker, StringComparison.Ordinal);
        if (begin < 0) return text;
        int end = text.IndexOf(EndMarker, begin, StringComparison.Ordinal);
        int after = end < 0 ? text.Length : text.IndexOf('\n', end) is var nl and >= 0 ? nl + 1 : text.Length;
        return text[..begin].TrimEnd('\r', '\n') + (after < text.Length ? "\r\n" + text[after..] : "\r\n");
    }

    /// <summary>Une seule écriture à la fois dans l'appli (ex. activation pendant une mise à jour des listes).</summary>
    private static readonly object WriteLock = new();

    /// <summary>
    /// Le fichier hosts est souvent ouvert par un autre programme : Windows Defender l'analyse dès qu'il change,
    /// et le service DNS de Windows le relit en entier (long avec des centaines de milliers de domaines).
    /// On écrit donc en trois temps :
    /// 1. écriture normale, en réessayant environ 5 s ;
    /// 2. sinon, le nouveau contenu est préparé à côté puis prend la place de l'ancien fichier d'un coup
    ///    (possible même pendant qu'un autre programme le lit, s'il autorise la suppression), environ 25 s ;
    /// 3. sinon, Windows fera le remplacement au prochain démarrage, avant que quoi que ce soit ne l'ouvre.
    /// </summary>
    private const int DirectAttempts = 20;
    private const int ReplaceAttempts = 100;
    private const int ReadAttempts = 120;

    private string ReadHosts()
    {
        // Une modification attend le redémarrage : c'est elle, l'état voulu, qu'il faut lire et compléter.
        string path = File.Exists(PendingPath) ? PendingPath : _hostsPath;
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                if (!File.Exists(path)) return "";
                // FileShare.ReadWrite : on peut lire même si un autre programme a le fichier ouvert.
                using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using var reader = new StreamReader(stream, Utf8NoBom, detectEncodingFromByteOrderMarks: true);
                return reader.ReadToEnd();
            }
            catch (IOException ex) when (IsLocked(ex) && attempt < ReadAttempts)
            {
                Thread.Sleep(_retryDelay);
            }
        }
    }

    private void Write(string content)
    {
        LastWriteDeferred = false;

        // 1. Écriture normale.
        for (int attempt = 1; attempt <= DirectAttempts; attempt++)
        {
            try
            {
                File.WriteAllText(_hostsPath, content, Utf8NoBom);
                DeletePending();
                return;
            }
            catch (IOException ex) when (IsLocked(ex))
            {
                Thread.Sleep(_retryDelay);
            }
        }

        // 2. Remplacement d'un coup par un fichier préparé à côté.
        File.WriteAllText(TempPath, content, Utf8NoBom);
        Exception? last = null;
        for (int attempt = 1; attempt <= ReplaceAttempts; attempt++)
        {
            try
            {
                SwapIn();
                DeletePending();
                return;
            }
            // On a les droits (l'écriture normale n'a pas dit "accès refusé") : un refus ici vient du verrou.
            catch (Exception ex) when (ex is UnauthorizedAccessException || ex is IOException io && IsLocked(io))
            {
                last = ex;
                Thread.Sleep(_retryDelay);
            }
        }

        // 3. Au prochain démarrage.
        if (!_allowRebootFallback)
        {
            File.Delete(TempPath);
            throw new IOException(LockedMessage, last);
        }
        File.Move(TempPath, PendingPath, overwrite: true);
        if (!MoveFileEx(PendingPath, _hostsPath, MoveFileReplaceExisting | MoveFileDelayUntilReboot))
            throw new IOException(LockedMessage, new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error()));
        LastWriteDeferred = true;
    }

    /// <summary>
    /// Met le fichier préparé à la place du fichier hosts. Windows refuse d'écraser un fichier ouvert,
    /// mais permet de le renommer : l'ancien est d'abord mis de côté (le programme qui le lit continue
    /// sur sa copie), puis le nouveau prend son nom. Si ça échoue, l'ancien reprend sa place.
    /// </summary>
    private void SwapIn()
    {
        string old = _hostsPath + ".ngpb-old";
        if (File.Exists(old)) File.Delete(old);
        File.Move(_hostsPath, old);
        try
        {
            File.Move(TempPath, _hostsPath);
        }
        catch
        {
            File.Move(old, _hostsPath);
            throw;
        }
        try { File.Delete(old); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { } // supprimé plus tard, quand il sera libéré
    }

    /// <summary>
    /// Une écriture a réussi : une ancienne modification en attente ne doit plus écraser le fichier au démarrage
    /// (sans son fichier source, le remplacement prévu ne fait plus rien).
    /// </summary>
    private void DeletePending()
    {
        if (File.Exists(PendingPath)) File.Delete(PendingPath);
    }

    private string LockedMessage =>
        $"Le fichier hosts ({_hostsPath}) est utilisé par un autre programme depuis 30 secondes " +
        "(le service DNS de Windows ou l'antivirus). Réessaie dans un moment, ou redémarre le PC.";

    private const int MoveFileReplaceExisting = 0x1;
    private const int MoveFileDelayUntilReboot = 0x4;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool MoveFileEx(string existingFileName, string? newFileName, int flags);

    /// <summary>Fichier verrouillé par un autre programme (ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION).</summary>
    private static bool IsLocked(IOException ex) => (ex.HResult & 0xFFFF) is 32 or 33;

    // Le fichier hosts doit être en UTF-8 sans BOM (ou ASCII), sinon Windows ignore la 1re ligne.
    private static readonly UTF8Encoding Utf8NoBom = new(false);

    [DllImport("dnsapi.dll", EntryPoint = "DnsFlushResolverCache")]
    private static extern uint DnsFlushResolverCacheNative();

    /// <summary>Vide le cache DNS de Windows (comme "ipconfig /flushdns") pour que le blocage s'applique tout de suite.</summary>
    public static void FlushDnsCache()
    {
        try { DnsFlushResolverCacheNative(); }
        catch (EntryPointNotFoundException) { }
        catch (DllNotFoundException) { }
    }
}
