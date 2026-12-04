using System.Security.Principal;
using System.Windows;
using NewGenPeerBlock.Core.Dns;
using NewGenPeerBlock.Core.Firewall;
using NewGenPeerBlock.Core.Settings;
using NewGenPeerBlock.Core.Startup;

namespace NewGenPeerBlock.App;

public partial class App : Application
{
    /// <summary>
    /// Argument d'une petite copie de l'appli lancée en administrateur, sans fenêtre, juste pour créer ou
    /// supprimer la tâche de démarrage quand on coche ou décoche l'option (l'appli principale reste ouverte).
    /// </summary>
    public const string ConfigureStartupArg = "--regler-demarrage";

    /// <summary>
    /// Argument passé par le désinstalleur (en administrateur, sans fenêtre) : retirer tout ce que NewGenPeerBlock a mis
    /// dans Windows (règles du pare-feu, DNS, fichier hosts, journal du pare-feu, tâche planifiée) avant d'effacer ses fichiers.
    /// Les réglages et les listes téléchargées (dossier NewGenPeerBlock de LocalAppData) restent, pour une réinstallation.
    /// </summary>
    public const string UninstallArg = "--desinstaller";

    private const string InstanceName = @"Local\NewGenPeerBlock";
    private Mutex? _instance;

    /// <summary>
    /// Vrai quand on quitte pour de bon. Sinon, fermer la fenêtre la cache
    /// seulement : l'appli continue de surveiller depuis la barre des tâches.
    /// </summary>
    public static bool IsExiting { get; private set; }

    public static void Quit()
    {
        IsExiting = true;
        Current.Shutdown();
    }

    protected override async void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        ShutdownMode = ShutdownMode.OnExplicitShutdown; // la fenêtre peut rester cachée (démarrage avec Windows)

        if (e.Args.Contains(ConfigureStartupArg))
        {
            Shutdown(ConfigureStartup());
            return;
        }
        if (e.Args.Contains(UninstallArg))
        {
            Shutdown(Uninstall());
            return;
        }

        // Une seule appli à la fois : deux filtres DNS et deux pare-feu se marcheraient dessus.
        // Relancée en administrateur, l'ancienne fenêtre est en train de se fermer : on lui laisse le temps.
        if (!TryTakeInstance(waitForPrevious: e.Args.Length > 0))
        {
            MessageBox.Show("NewGenPeerBlock est déjà ouvert : clique sur l'icône tesseract près de l'horloge.",
                "NewGenPeerBlock", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }

        string? notice = null;
        bool fromWindows = e.Args.Contains(StartupTask.StartupArg);
        if (fromWindows)
        {
            // Ouverture de session : la protection de la session d'avant est retirée, toujours.
            var cleanup = await Task.Run(() => SessionCleanup.Run(
                new WindowsFirewallBlocker(), new FirewallLogging(AppPaths.FirewallLogBackupFile), new WindowsDnsRedirect(AppPaths.DnsBackupFile),
                new HostsFileBlocker(backupPath: AppPaths.HostsBackupFile), new VpnKillSwitchFirewall(), new ProgramFirewall()));
            var settings = AppSettings.Load(AppPaths.SettingsFile);
            if (!settings.StartWithWindows)
            {
                // Option décochée : la tâche a fini son travail, elle disparaît. Plus rien de NewGenPeerBlock dans Windows.
                try { StartupTask.Unregister(); } catch (InvalidOperationException) { }
                Shutdown();
                return;
            }
            notice = (cleanup.RemovedSomething ? cleanup.Summary + " " : "")
                     + "Protection désactivée : choisis tes listes et clique sur « Activer la protection ».";
            if (cleanup.Errors.Count > 0) notice += " Problème : " + string.Join(" ; ", cleanup.Errors);
        }

        var window = new MainWindow();
        MainWindow = window;
        // « Toujours démarrer caché » (Paramètres) : directement dans la barre des tâches. Pas quand l'appli se relance
        // en administrateur pour finir une action (arguments) : on veut voir le résultat.
        if (!fromWindows && e.Args.Length == 0 && AppSettings.Load(AppPaths.SettingsFile).StartHidden)
            await window.StartAsync(hidden: true, "Clique sur l'icône tesseract pour ouvrir la fenêtre.", "NewGenPeerBlock est dans la barre des tâches");
        else
            await window.StartAsync(hidden: fromWindows, notice);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _instance?.Dispose();
        base.OnExit(e);
    }

    private bool TryTakeInstance(bool waitForPrevious)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(waitForPrevious ? 10 : 0);
        while (true)
        {
            try
            {
                var mutex = new Mutex(false, InstanceName, out bool createdNew);
                if (createdNew)
                {
                    _instance = mutex;
                    return true;
                }
                mutex.Dispose();
            }
            catch (UnauthorizedAccessException)
            {
                // Créé par une appli lancée en administrateur : elle tourne, on ne peut pas l'ouvrir.
            }
            if (DateTime.UtcNow >= deadline) return false;
            Thread.Sleep(200);
        }
    }

    /// <summary>
    /// Copie lancée en administrateur par la case « Lancer au démarrage de Windows » : crée ou supprime la tâche
    /// selon le réglage enregistré et la protection en place. Code de sortie 0 si tout va bien.
    /// </summary>
    private static int Uninstall()
    {
        try
        {
            var result = SessionCleanup.Run(
                new WindowsFirewallBlocker(), new FirewallLogging(AppPaths.FirewallLogBackupFile), new WindowsDnsRedirect(AppPaths.DnsBackupFile),
                new HostsFileBlocker(backupPath: AppPaths.HostsBackupFile), new VpnKillSwitchFirewall(), new ProgramFirewall());
            try { StartupTask.Unregister(); } catch (InvalidOperationException) { }
            return result.Errors.Count == 0 ? 0 : 1;
        }
        catch (Exception)
        {
            return 1;
        }
    }

    private static int ConfigureStartup()
    {
        try
        {
            var settings = AppSettings.Load(AppPaths.SettingsFile);
            bool protection = new WindowsFirewallBlocker().CountRules() > 0
                              || new WindowsDnsRedirect(AppPaths.DnsBackupFile).IsActive
                              || new FirewallLogging(AppPaths.FirewallLogBackupFile).IsEnabledByUs
                              || new VpnKillSwitchFirewall().IsEngaged()
                              || new ProgramFirewall().CountRules() > 0;
            StartupTask.Sync(settings.StartWithWindows, protection, Environment.ProcessPath!, CurrentUser());
            return 0;
        }
        catch (Exception)
        {
            return 1;
        }
    }

    public static string CurrentUser()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.Name;
    }
}
