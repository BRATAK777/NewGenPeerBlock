using System.Collections.Concurrent;
using System.Globalization;
using System.IO.Compression;
using NewGenPeerBlock.Core.Lists;

// Télécharge toutes les listes par défaut (menaces, pays, organisations, FAI, domaines) et les range,
// compressées, dans cache-initial/ à la racine du projet. Le build copie ce dossier à côté de l'exe :
// au premier lancement, l'appli n'a rien à télécharger, seulement les mises à jour ensuite.
//
// Une liste en échec garde son ancienne copie (si elle existe) : relancer plus tard suffit.

string root = args.Length > 0 ? Path.GetFullPath(args[0]) : FindProjectRoot();
string seedDir = Path.Combine(root, BlocklistCollector.SeedFolderName);
Directory.CreateDirectory(seedDir);
string work = Directory.CreateTempSubdirectory("ngpb-seed-").FullName;

var ipSources = DefaultSources.Create().Concat(GeoSources.Create()).Concat(OrganizationSources.Create()).Concat(IspSources.Create())
    .Where(s => !s.IsLocalFile).DistinctBy(s => s.Id).ToList();
var domainSources = DefaultDomainSources.Create().Where(s => !s.IsLocalFile).ToList();
int total = ipSources.Count + domainSources.Count, done = 0;
Console.WriteLine($"{total} listes à télécharger dans {seedDir}\n");

var dates = ReadDates(Path.Combine(seedDir, BlocklistCollector.SeedDatesFile));
var failures = new ConcurrentBag<string>();
using var collector = new BlocklistCollector(work, seedDirectory: Path.Combine(work, "aucun"));
using var gate = new SemaphoreSlim(6); // quelques téléchargements à la fois : poli avec les serveurs (RIPEstat surtout)

async Task Seed(BlocklistSource source, Func<BlocklistSource, Task> download)
{
    await gate.WaitAsync();
    try
    {
        for (int attempt = 1; ; attempt++)
        {
            try
            {
                await download(source);
                break;
            }
            catch (Exception ex) when (attempt < 3 && ex is HttpRequestException or TaskCanceledException)
            {
                await Task.Delay(TimeSpan.FromSeconds(3 * attempt));
            }
        }

        string text = Path.Combine(work, source.Id + ".txt");
        string target = Path.Combine(seedDir, source.Id + ".txt.gz");
        await using (var input = File.OpenRead(text))
        await using (var output = File.Create(target + ".tmp"))
        await using (var gzip = new GZipStream(output, CompressionLevel.SmallestSize))
            await input.CopyToAsync(gzip);
        File.Move(target + ".tmp", target, overwrite: true);
        lock (dates) dates[source.Id] = DateTime.UtcNow;

        int n = Interlocked.Increment(ref done);
        Console.WriteLine($"[{n,3}/{total}] OK     {source.Name}  ({new FileInfo(target).Length / 1024:N0} Ko)");
    }
    catch (Exception ex)
    {
        int n = Interlocked.Increment(ref done);
        failures.Add(source.Name);
        Console.WriteLine($"[{n,3}/{total}] ÉCHEC  {source.Name} : {ex.Message}");
    }
    finally
    {
        gate.Release();
    }
}

await Task.WhenAll(
    ipSources.Select(s => Seed(s, src => collector.DownloadAsync(src)))
        .Concat(domainSources.Select(s => Seed(s, src => collector.DownloadDomainsAsync(src)))));

WriteDates(Path.Combine(seedDir, BlocklistCollector.SeedDatesFile), dates);
Directory.Delete(work, recursive: true);

long size = new DirectoryInfo(seedDir).EnumerateFiles().Sum(f => f.Length);
Console.WriteLine($"\n{total - failures.Count} / {total} listes à jour · cache-initial : {size / 1024.0 / 1024.0:N1} Mo");
if (!failures.IsEmpty)
    Console.WriteLine($"En échec (ancienne copie gardée s'il y en a une) : {string.Join(", ", failures.Order())}");
return failures.IsEmpty ? 0 : 1;

static string FindProjectRoot()
{
    for (var dir = new DirectoryInfo(Environment.CurrentDirectory); dir is not null; dir = dir.Parent)
        if (File.Exists(Path.Combine(dir.FullName, "NewGenPeerBlock.sln"))) return dir.FullName;
    throw new DirectoryNotFoundException("Lance l'outil depuis le dossier du projet (là où se trouve NewGenPeerBlock.sln).");
}

static Dictionary<string, DateTime> ReadDates(string file)
{
    var dates = new Dictionary<string, DateTime>();
    if (!File.Exists(file)) return dates;
    foreach (string line in File.ReadLines(file))
    {
        var parts = line.Split('\t');
        if (parts.Length == 2 && DateTime.TryParse(parts[1], CultureInfo.InvariantCulture, DateTimeStyles.RoundtripKind, out var d))
            dates[parts[0]] = d.ToUniversalTime();
    }
    return dates;
}

static void WriteDates(string file, Dictionary<string, DateTime> dates) =>
    File.WriteAllLines(file, dates.OrderBy(d => d.Key, StringComparer.Ordinal)
        .Select(d => $"{d.Key}\t{d.Value.ToString("o", CultureInfo.InvariantCulture)}"));
