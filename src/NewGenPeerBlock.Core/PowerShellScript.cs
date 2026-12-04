using System.Diagnostics;
using System.Text;

namespace NewGenPeerBlock.Core;

/// <summary>
/// Lance un petit script PowerShell sans fenêtre, pour les réglages de Windows qui n'ont pas d'API simple en C#
/// (serveurs DNS des cartes réseau, journalisation du pare-feu). Le script est passé encodé
/// (<c>-EncodedCommand</c>) : rien à échapper dans la ligne de commande.
/// </summary>
public static class PowerShellScript
{
    /// <summary>Exécute le script et renvoie ce qu'il écrit. <paramref name="what"/> : pour le message d'erreur (« changer les réglages DNS »).</summary>
    public static string Run(string script, string what)
    {
        string encoded = Convert.ToBase64String(Encoding.Unicode.GetBytes("$ErrorActionPreference = 'Stop'\n" + script));
        var info = new ProcessStartInfo("powershell.exe", $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {encoded}")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            StandardOutputEncoding = Encoding.UTF8,
        };
        using var process = Process.Start(info) ?? throw new InvalidOperationException("Impossible de lancer PowerShell.");
        var output = process.StandardOutput.ReadToEndAsync(); // les deux flux en même temps : pas de blocage si l'un se remplit
        string error = process.StandardError.ReadToEnd();
        if (!process.WaitForExit(60_000))
        {
            process.Kill();
            throw new InvalidOperationException($"Impossible de {what} : Windows ne répond pas.");
        }
        if (process.ExitCode != 0)
            throw new InvalidOperationException($"Impossible de {what} : " + (error.Length > 0 ? error.Trim() : $"code {process.ExitCode}"));
        return output.Result;
    }

    /// <summary>Une liste PowerShell de chaînes : @('a','b'). Les apostrophes sont doublées.</summary>
    public static string List(IEnumerable<string> items) => "@(" + string.Join(",", items.Select(Quote)) + ")";

    public static string Quote(string value) => "'" + value.Replace("'", "''") + "'";
}
