using NewGenPeerBlock.Core.Monitoring;

namespace NewGenPeerBlock.Tests;

public class DetectionLogPruneTests
{
    [Fact]
    public void Old_lines_are_removed_header_and_recent_lines_kept()
    {
        string path = Path.Combine(Path.GetTempPath(), $"ngpb-test-{Guid.NewGuid():N}.csv");
        try
        {
            File.WriteAllLines(path,
            [
                "Date;Listes;Processus;PID;Source;Destination;Protocole;Action",
                "2026-10-01 10:00:00;level1;chrome;1;a;b;TCP;Détectée",
                "2026-12-03 10:00:00;level1;chrome;1;a;b;TCP;Bloquée",
                "ligne abîmée",
            ]);

            int removed = DetectionLog.Prune(path, new DateTime(2026, 11, 4));

            Assert.Equal(1, removed);
            var lines = File.ReadAllLines(path);
            Assert.Equal(3, lines.Length);
            Assert.StartsWith("Date;", lines[0]);
            Assert.StartsWith("2026-12-03", lines[1]);
        }
        finally
        {
            File.Delete(path);
        }
    }

    [Fact]
    public void Missing_file_is_not_an_error() =>
        Assert.Equal(0, DetectionLog.Prune(Path.Combine(Path.GetTempPath(), "absent-" + Guid.NewGuid() + ".csv"), DateTime.Now));
}
