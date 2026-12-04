using System.Diagnostics;
using System.Security;
using System.Text;

namespace NewGenPeerBlock.Core.Startup;

/// <summary>
/// La tâche planifiée « NewGenPeerBlock » du Planificateur de tâches de Windows, lancée à l'ouverture de session.
///
/// Elle sert à deux choses :
/// <list type="bullet">
/// <item>Remettre le PC à zéro après un redémarrage : la protection de la session d'avant (règles du pare-feu,
/// DNS de Windows) est retirée, même si l'appli avait été quittée ou avait planté. Sans l'option « Lancer au
/// démarrage », la tâche se supprime ensuite toute seule : il ne reste plus rien de NewGenPeerBlock.</item>
/// <item>Option « Lancer au démarrage de Windows » : l'appli s'ouvre ensuite dans la barre des tâches,
/// protection désactivée. C'est l'utilisateur qui l'active.</item>
/// </list>
///
/// Pourquoi une tâche planifiée et pas la clé « Run » du registre : la tâche lance l'appli avec les droits
/// administrateur sans demande de Windows (option « exécuter avec les autorisations maximales »), et il en faut
/// pour retirer des règles du pare-feu. La créer ou la supprimer demande les droits administrateur une fois.
/// </summary>
public static class StartupTask
{
    public const string TaskName = "NewGenPeerBlock";

    /// <summary>Argument passé par la tâche : nettoyer la session précédente, puis rester ou quitter selon l'option.</summary>
    public const string StartupArg = "--demarrage-windows";

    /// <summary>
    /// Description XML de la tâche (format du Planificateur de tâches). Réglages importants :
    /// pas de limite de durée (sinon Windows arrête l'appli au bout de 72 h), démarre aussi sur batterie,
    /// priorité normale (7 par défaut, c'est-à-dire « basse »).
    /// </summary>
    public static string BuildXml(string exePath, string userId)
    {
        string user = SecurityElement.Escape(userId);
        return $"""
            <?xml version="1.0" encoding="UTF-16"?>
            <Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
              <RegistrationInfo>
                <Description>NewGenPeerBlock : à l'ouverture de session, retire la protection de la session précédente (pare-feu, DNS), puis ouvre l'application si l'option « Lancer au démarrage de Windows » est cochée. La protection n'est jamais activée automatiquement.</Description>
              </RegistrationInfo>
              <Triggers>
                <LogonTrigger>
                  <Enabled>true</Enabled>
                  <UserId>{user}</UserId>
                </LogonTrigger>
              </Triggers>
              <Principals>
                <Principal id="Author">
                  <UserId>{user}</UserId>
                  <LogonType>InteractiveToken</LogonType>
                  <RunLevel>HighestAvailable</RunLevel>
                </Principal>
              </Principals>
              <Settings>
                <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
                <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
                <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
                <AllowHardTerminate>true</AllowHardTerminate>
                <StartWhenAvailable>false</StartWhenAvailable>
                <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
                <AllowStartOnDemand>true</AllowStartOnDemand>
                <Enabled>true</Enabled>
                <Hidden>false</Hidden>
                <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
                <Priority>4</Priority>
              </Settings>
              <Actions Context="Author">
                <Exec>
                  <Command>{SecurityElement.Escape(exePath)}</Command>
                  <Arguments>{StartupArg}</Arguments>
                </Exec>
              </Actions>
            </Task>
            """;
    }

    /// <summary>La tâche existe (lecture possible sans droits administrateur).</summary>
    public static bool Exists() => RunSchtasks(["/Query", "/TN", TaskName]).ExitCode == 0;

    /// <summary>Crée la tâche, ou la remplace (chemin de l'exe à jour). Droits administrateur nécessaires.</summary>
    public static void Register(string exePath, string userId)
    {
        string xmlFile = Path.Combine(Path.GetTempPath(), $"NewGenPeerBlock-tache-{Guid.NewGuid():N}.xml");
        try
        {
            File.WriteAllText(xmlFile, BuildXml(exePath, userId), Encoding.Unicode); // UTF-16, comme annoncé dans le XML
            var (code, output) = RunSchtasks(["/Create", "/TN", TaskName, "/XML", xmlFile, "/F"]);
            if (code != 0)
                throw new InvalidOperationException("Création de la tâche de démarrage impossible : " + output.Trim());
        }
        finally
        {
            File.Delete(xmlFile);
        }
    }

    /// <summary>
    /// La tâche est utile si l'option « Lancer au démarrage » est cochée, ou si une protection est en place
    /// (à retirer au prochain démarrage). Sinon elle est supprimée : il ne reste rien dans Windows.
    /// </summary>
    public static bool IsNeeded(bool startWithWindows, bool protectionInPlace) => startWithWindows || protectionInPlace;

    /// <summary>Crée ou supprime la tâche selon <see cref="IsNeeded"/>. Droits administrateur nécessaires.</summary>
    public static void Sync(bool startWithWindows, bool protectionInPlace, string exePath, string userId)
    {
        if (IsNeeded(startWithWindows, protectionInPlace)) Register(exePath, userId);
        else Unregister();
    }

    /// <summary>Supprime la tâche si elle existe. Droits administrateur nécessaires.</summary>
    public static void Unregister()
    {
        if (!Exists()) return;
        var (code, output) = RunSchtasks(["/Delete", "/TN", TaskName, "/F"]);
        if (code != 0)
            throw new InvalidOperationException("Suppression de la tâche de démarrage impossible : " + output.Trim());
    }

    private static (int ExitCode, string Output) RunSchtasks(IEnumerable<string> arguments)
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "schtasks.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        foreach (string argument in arguments) info.ArgumentList.Add(argument); // pas de ligne de commande à assembler
        using var process = Process.Start(info)!;
        string output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
        process.WaitForExit();
        return (process.ExitCode, output);
    }
}
