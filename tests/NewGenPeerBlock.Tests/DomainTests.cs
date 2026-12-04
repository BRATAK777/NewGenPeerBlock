using System.Text;
using NewGenPeerBlock.Core.Dns;
using NewGenPeerBlock.Core.Lists;

namespace NewGenPeerBlock.Tests;

public class DomainListParserTests
{
    private static List<string> Parse(string text) => DomainListParser.Parse(new StringReader(text)).ToList();

    [Fact]
    public void Reads_hosts_format_and_ignores_localhost()
    {
        var domains = Parse("""
            # Bluetack HOSTS
            127.0.0.1  localhost
            ::1        localhost
            127.0.0.1  Bad-Site.COM.
            0.0.0.0    a.evil.net b.evil.net   # deux domaines sur une ligne
            0.0.0.0 0.0.0.0
            """);

        Assert.Equal(["bad-site.com", "a.evil.net", "b.evil.net"], domains);
    }

    [Fact]
    public void Reads_plain_and_wildcard_domains()
    {
        var domains = Parse("""
            ! commentaire style AdBlock
            phishing.example
            *.tracker.example
            pas_un domaine
            1.2.3.4
            nodot
            -bad-.example
            """);

        // "pas_un" et "nodot" n'ont pas de point, 1.2.3.4 est une IP, "-bad-" commence par un tiret.
        Assert.Equal(["phishing.example", "tracker.example"], domains);
    }
}

public class DomainBlocklistTests
{
    private static DomainSnapshot Snapshot(string id, bool enabled, params string[] domains) => new()
    {
        Source = new BlocklistSource { Id = id, Name = id, Url = "", Category = "", Kind = ListKind.Domains, Enabled = enabled },
        Domains = domains.ToHashSet(),
    };

    [Fact]
    public void Merges_enabled_lists_and_removes_exceptions_with_subdomains()
    {
        var result = DomainBlocklist.Build(
            [
                Snapshot("a", true, "evil.com", "cdn.good.com", "x.org"),
                Snapshot("b", true, "evil.com", "good.com"),
                Snapshot("c", false, "disabled.net"),
            ],
            exceptions: ["Good.com"]);

        Assert.Equal(["evil.com", "x.org"], result);
    }

    [Fact]
    public void Match_finds_parent_domain()
    {
        var snapshots = new[] { Snapshot("a", true, "evil.com"), Snapshot("b", true, "other.com") };
        var matches = DomainBlocklist.Match(snapshots, "login.evil.com");
        Assert.Equal("a", Assert.Single(matches).Id);
        Assert.Empty(DomainBlocklist.Match(snapshots, "notevil.com"));
    }
}

/// <summary>Le fichier hosts est simulé dans un dossier temporaire : on ne touche jamais au vrai.</summary>
public sealed class HostsFileBlockerTests : IDisposable
{
    private const string Original =
        "# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n#\t127.0.0.1       localhost\r\n192.168.1.10 nas.local\r\n";

    private readonly string _dir = Directory.CreateTempSubdirectory("ngpb-hosts-").FullName;
    private string HostsPath => Path.Combine(_dir, "hosts");
    private string BackupPath => Path.Combine(_dir, "backup", "hosts.backup");

    public HostsFileBlockerTests() => File.WriteAllText(HostsPath, Original);

    private HostsFileBlocker Blocker => new(HostsPath, BackupPath);

    [Fact]
    public void Apply_keeps_user_lines_and_writes_section()
    {
        int written = Blocker.Apply(["evil.com", "phish.net"], flushDns: false);
        string text = File.ReadAllText(HostsPath);

        Assert.Equal(2, written);
        Assert.StartsWith(Original, text);
        Assert.Contains("0.0.0.0 evil.com\r\n", text);
        Assert.Contains("0.0.0.0 phish.net\r\n", text);
        Assert.Contains(HostsFileBlocker.EndMarker, text);
        Assert.Equal(2, Blocker.CountEntries());
        Assert.Equal(Original, File.ReadAllText(BackupPath));
    }

    [Fact]
    public void Apply_twice_replaces_section_instead_of_adding()
    {
        Blocker.Apply(["a.com", "b.com", "c.com"], flushDns: false);
        Blocker.Apply(["d.com"], flushDns: false);
        string text = File.ReadAllText(HostsPath);

        Assert.Equal(1, Blocker.CountEntries());
        Assert.DoesNotContain("a.com", text);
        Assert.Single(text.Split(HostsFileBlocker.BeginMarker)[1..]);
    }

    [Fact]
    public void RemoveAll_restores_the_original_file_exactly()
    {
        Blocker.Apply(["evil.com"], flushDns: false);
        int removed = Blocker.RemoveAll(flushDns: false);

        Assert.Equal(1, removed);
        Assert.Equal(Original, File.ReadAllText(HostsPath));
        Assert.Equal(0, Blocker.CountEntries());
    }

    [Fact]
    public void Same_domains_again_does_not_rewrite_the_file()
    {
        Blocker.Apply(["a.com", "b.com"], flushDns: false);
        var past = new DateTime(2020, 1, 1);
        File.SetLastWriteTime(HostsPath, past);

        Assert.Equal(2, Blocker.Apply(["a.com", "b.com"], flushDns: false));
        Assert.Equal(past, File.GetLastWriteTime(HostsPath));   // rien réécrit : pas de nouvelle analyse par Windows

        Blocker.Apply(["a.com", "c.com"], flushDns: false);
        Assert.NotEqual(past, File.GetLastWriteTime(HostsPath)); // contenu différent : réécrit
    }

    [Fact]
    public async Task Waits_while_another_program_has_the_file_open()
    {
        // Comme Windows Defender qui analyse le fichier : ouvert sans partage, relâché une demi-seconde plus tard.
        var locker = new FileStream(HostsPath, FileMode.Open, FileAccess.Read, FileShare.None);
        var release = Task.Run(async () => { await Task.Delay(500); locker.Dispose(); });

        int written = Blocker.Apply(["evil.com"], flushDns: false);
        await release;

        Assert.Equal(1, written);
        Assert.Contains("0.0.0.0 evil.com\r\n", File.ReadAllText(HostsPath));
    }

    /// <summary>Essais rapprochés et jamais de remplacement au redémarrage : les tests restent rapides et sans droits admin.</summary>
    private HostsFileBlocker FastBlocker => new(HostsPath, BackupPath, allowRebootFallback: false, retryDelay: TimeSpan.FromMilliseconds(5));

    [Fact]
    public void Replaces_the_file_while_another_program_keeps_reading_it()
    {
        // Comme le service DNS qui relit un gros fichier hosts : ouvert en lecture tout du long,
        // écriture interdite, mais suppression (donc remplacement) permise.
        FastBlocker.Apply(["evil.com"], flushDns: false);
        using (new FileStream(HostsPath, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete))
        {
            Assert.Equal(1, FastBlocker.RemoveAll(flushDns: false));
        }

        Assert.Equal(Original, File.ReadAllText(HostsPath));
        Assert.False(File.Exists(HostsPath + ".ngpb-new"));
    }

    [Fact]
    public void Locked_for_good_fails_cleanly_without_touching_the_file()
    {
        FastBlocker.Apply(["evil.com"], flushDns: false);
        string before = File.ReadAllText(HostsPath);
        using (new FileStream(HostsPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            var ex = Assert.Throws<IOException>(() => FastBlocker.RemoveAll(flushDns: false));
            Assert.Contains("redémarre le PC", ex.Message);
        }

        Assert.Equal(before, File.ReadAllText(HostsPath));
        Assert.False(File.Exists(HostsPath + ".ngpb-new"));
    }

    [Fact]
    public void Lines_added_by_user_after_our_section_are_kept()
    {
        Blocker.Apply(["evil.com"], flushDns: false);
        File.AppendAllText(HostsPath, "10.0.0.5 imprimante.local\r\n");
        Blocker.RemoveAll(flushDns: false);

        Assert.Equal(Original + "10.0.0.5 imprimante.local\r\n", File.ReadAllText(HostsPath));
    }

    [Fact]
    public void Writes_utf8_without_bom()
    {
        Blocker.Apply(["evil.com"], flushDns: false);
        byte[] bytes = File.ReadAllBytes(HostsPath);
        Assert.False(bytes is [0xEF, 0xBB, 0xBF, ..]);
        Assert.Contains("domaines bloqués", Encoding.UTF8.GetString(bytes));
    }

    public void Dispose() => Directory.Delete(_dir, recursive: true);
}
