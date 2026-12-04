using NewGenPeerBlock.Core.Dns;
using NewGenPeerBlock.Core.Firewall;

namespace NewGenPeerBlock.Core.Startup;

/// <summary>Ce que le nettoyage a retiré.</summary>
public sealed record CleanupResult(int FirewallRules, bool DnsRestored, int HostsEntries, IReadOnlyList<string> Errors, bool LogRestored = false)
{
    public bool RemovedSomething => FirewallRules > 0 || DnsRestored || HostsEntries > 0 || LogRestored;

    /// <summary>En une phrase, pour la notification d'ouverture de session.</summary>
    public string Summary
    {
        get
        {
            var parts = new List<string>();
            if (FirewallRules > 0) parts.Add($"{FirewallRules} règle(s) du pare-feu supprimée(s)");
            if (DnsRestored) parts.Add("DNS de Windows remis comme avant");
            if (HostsEntries > 0) parts.Add($"{HostsEntries:N0} domaines retirés du fichier hosts");
            if (LogRestored) parts.Add("journal du pare-feu remis comme avant");
            return parts.Count == 0 ? "Rien à retirer." : "Protection de la session précédente retirée : " + string.Join(", ", parts) + ".";
        }
    }
}

/// <summary>
/// Remet le PC comme si NewGenPeerBlock n'avait rien bloqué : règles du pare-feu supprimées, journal du
/// pare-feu et DNS de Windows remis comme avant, ancienne section du fichier hosts retirée. Lancé à l'ouverture de session par la tâche
/// <see cref="StartupTask"/> : après un redémarrage, la protection n'est jamais encore là, c'est l'utilisateur
/// qui l'active. Droits administrateur nécessaires. Chaque étape est tentée même si une autre échoue.
/// </summary>
public static class SessionCleanup
{
    /// <param name="killSwitch">Le coupe-circuit VPN : retiré lui aussi, sinon un PC redémarré sans VPN resterait sans Internet.</param>
    public static CleanupResult Run(WindowsFirewallBlocker firewall, FirewallLogging logging, WindowsDnsRedirect redirect, HostsFileBlocker hosts,
                                    VpnKillSwitchFirewall? killSwitch = null, ProgramFirewall? programs = null)
    {
        var errors = new List<string>();
        int rules = 0, hostsEntries = 0;
        bool dns = false, log = false;

        try { rules = firewall.RemoveAll(); }
        catch (Exception ex) { errors.Add("Pare-feu : " + ex.Message); }

        try { if (programs is not null) rules += programs.RemoveAll(); }
        catch (Exception ex) { errors.Add("Programmes bloqués : " + ex.Message); }

        try { if (killSwitch is not null) rules += killSwitch.Disengage(); }
        catch (Exception ex) { errors.Add("Coupe-circuit VPN : " + ex.Message); }

        try
        {
            if (logging.IsEnabledByUs)
            {
                logging.Restore();
                log = true;
            }
        }
        catch (Exception ex) { errors.Add("Journal du pare-feu : " + ex.Message); }

        try
        {
            if (redirect.IsActive)
            {
                redirect.Restore();
                dns = true;
            }
        }
        catch (Exception ex) { errors.Add("DNS : " + ex.Message); }

        try { hostsEntries = hosts.RemoveAll(); }
        catch (Exception ex) { errors.Add("Fichier hosts : " + ex.Message); }

        return new CleanupResult(rules, dns, hostsEntries, errors, log);
    }
}
