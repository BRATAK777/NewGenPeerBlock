using System.Xml.Linq;
using NewGenPeerBlock.Core.Startup;

namespace NewGenPeerBlock.Tests;

public class StartupTaskTests
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";

    [Fact]
    public void Task_runs_the_app_at_logon_with_admin_rights_and_no_time_limit()
    {
        var xml = XDocument.Parse(StartupTask.BuildXml(@"C:\Program Files\NewGenPeerBlock\NewGenPeerBlock.exe", @"PC\Élève"));

        Assert.Equal(@"PC\Élève", xml.Descendants(Ns + "LogonTrigger").Single().Element(Ns + "UserId")!.Value);
        Assert.Equal("HighestAvailable", xml.Descendants(Ns + "RunLevel").Single().Value);
        Assert.Equal("PT0S", xml.Descendants(Ns + "ExecutionTimeLimit").Single().Value);        // pas arrêtée au bout de 72 h
        Assert.Equal("false", xml.Descendants(Ns + "DisallowStartIfOnBatteries").Single().Value); // portable sur batterie
        Assert.Equal(@"C:\Program Files\NewGenPeerBlock\NewGenPeerBlock.exe", xml.Descendants(Ns + "Command").Single().Value);
        Assert.Equal(StartupTask.StartupArg, xml.Descendants(Ns + "Arguments").Single().Value);
    }

    [Fact]
    public void Special_characters_in_the_path_are_escaped()
    {
        var xml = XDocument.Parse(StartupTask.BuildXml(@"C:\Tom & Jerry\<app>.exe", "PC\\user"));
        Assert.Equal(@"C:\Tom & Jerry\<app>.exe", xml.Descendants(Ns + "Command").Single().Value);
    }

    [Theory]
    [InlineData(false, false, false)] // rien à faire au démarrage : la tâche disparaît
    [InlineData(true, false, true)]   // ouvrir l'appli
    [InlineData(false, true, true)]   // retirer la protection au prochain démarrage
    [InlineData(true, true, true)]
    public void Task_exists_only_when_useful(bool startWithWindows, bool protectionInPlace, bool needed) =>
        Assert.Equal(needed, StartupTask.IsNeeded(startWithWindows, protectionInPlace));
}

public class SessionCleanupTests
{
    [Fact]
    public void Summary_lists_what_was_removed()
    {
        var result = new CleanupResult(FirewallRules: 12, DnsRestored: true, HostsEntries: 0, Errors: []);
        Assert.True(result.RemovedSomething);
        Assert.Equal("Protection de la session précédente retirée : 12 règle(s) du pare-feu supprimée(s), DNS de Windows remis comme avant.",
            result.Summary);
    }

    [Fact]
    public void Nothing_to_remove()
    {
        var result = new CleanupResult(0, false, 0, []);
        Assert.False(result.RemovedSomething);
        Assert.Equal("Rien à retirer.", result.Summary);
    }
}
