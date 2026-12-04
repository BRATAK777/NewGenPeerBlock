using System.Globalization;
using System.Text.RegularExpressions;

namespace NewGenPeerBlock.Core.Firewall;

/// <summary>Les jours où une plage horaire s'applique.</summary>
public enum ScheduleDays
{
    Every,      // tous les jours
    Weekdays,   // du lundi au vendredi
    Weekend,    // samedi et dimanche
}

/// <summary>Un programme privé d'Internet, toujours ou pendant une plage horaire. Enregistré dans les réglages.</summary>
public sealed class ProgramBlockSetting
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N")[..8];

    /// <summary>Chemin complet de l'exécutable : c'est lui que le pare-feu reconnaît.</summary>
    public string Path { get; set; } = "";

    public bool Enabled { get; set; } = true;

    /// <summary>Faux : bloqué tout le temps (protection activée). Vrai : seulement de <see cref="From"/> à <see cref="To"/>.</summary>
    public bool Scheduled { get; set; }

    /// <summary>Heures « HH:mm ». Si <see cref="To"/> est avant <see cref="From"/>, la plage passe minuit (22:00 → 07:00).</summary>
    public string From { get; set; } = "22:00";
    public string To { get; set; } = "07:00";

    public ScheduleDays Days { get; set; } = ScheduleDays.Every;

    public string Name => System.IO.Path.GetFileNameWithoutExtension(Path);
}

/// <summary>
/// Les plages horaires : un programme est-il bloqué à cette heure-ci ?
/// Une plage qui passe minuit appartient au jour où elle commence : « du lundi au vendredi, 22 h → 7 h » bloque
/// la nuit du vendredi au samedi jusqu'à 7 h, mais pas celle du dimanche au lundi.
/// </summary>
public static class ProgramSchedule
{
    /// <summary>« 22:00 », « 22h00 », « 22h », « 7 » → une heure de la journée.</summary>
    public static bool TryParseTime(string? text, out TimeSpan time)
    {
        time = default;
        var m = Regex.Match(text?.Trim() ?? "", @"^(\d{1,2})(?:[:hH](\d{2})?)?$");
        if (!m.Success) return false;
        int hours = int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture);
        int minutes = m.Groups[2].Success ? int.Parse(m.Groups[2].Value, CultureInfo.InvariantCulture) : 0;
        if (hours > 23 || minutes > 59) return false;
        time = new TimeSpan(hours, minutes, 0);
        return true;
    }

    /// <summary>L'heure écrite proprement (« 7h » → « 07:00 »), ou le texte tel quel s'il est illisible.</summary>
    public static string Normalize(string text) => TryParseTime(text, out var t) ? t.ToString(@"hh\:mm", CultureInfo.InvariantCulture) : text;

    /// <summary>Faux si une heure est illisible ou si la plage est vide (de 8 h à 8 h).</summary>
    public static bool IsValid(ProgramBlockSetting s) =>
        !s.Scheduled || (TryParseTime(s.From, out var from) && TryParseTime(s.To, out var to) && from != to);

    /// <summary>Le programme doit-il être bloqué à <paramref name="now"/> ?</summary>
    public static bool IsBlocked(ProgramBlockSetting s, DateTime now)
    {
        if (!s.Enabled || s.Path.Length == 0) return false;
        if (!s.Scheduled) return true;
        if (!TryParseTime(s.From, out var from) || !TryParseTime(s.To, out var to) || from == to) return false;

        var t = now.TimeOfDay;
        if (from < to) return t >= from && t < to && AppliesOn(s.Days, now.DayOfWeek);
        // passe minuit : le soir même, ou le matin du lendemain d'un jour qui compte
        return (t >= from && AppliesOn(s.Days, now.DayOfWeek))
            || (t < to && AppliesOn(s.Days, now.AddDays(-1).DayOfWeek));
    }

    public static bool AppliesOn(ScheduleDays days, DayOfWeek day) => days switch
    {
        ScheduleDays.Weekdays => day is not (DayOfWeek.Saturday or DayOfWeek.Sunday),
        ScheduleDays.Weekend => day is DayOfWeek.Saturday or DayOfWeek.Sunday,
        _ => true,
    };

    /// <summary>« Toujours », « 22:00 → 07:00, du lundi au vendredi ».</summary>
    public static string Describe(ProgramBlockSetting s) => !s.Scheduled ? "Toujours" :
        $"{s.From} → {s.To}" + s.Days switch
        {
            ScheduleDays.Weekdays => ", du lundi au vendredi",
            ScheduleDays.Weekend => ", le week-end",
            _ => ", tous les jours",
        };
}

/// <summary>
/// Les règles du pare-feu des programmes bloqués : une règle sortante et une entrante par programme, sur le chemin
/// de l'exécutable. Groupe séparé : la protection par listes ne les touche pas, et inversement.
/// </summary>
public sealed class ProgramFirewall
{
    public const string RuleGroup = "NewGenPeerBlock - Programmes";
    private const int ActionBlock = 0;
    private const int DirectionIn = 1;
    private const int DirectionOut = 2;
    private const int AllProfiles = 0x7FFFFFFF;

    /// <summary>Le nom des deux règles d'un programme (« NewGenPeerBlock - Programme qbittorrent [a1b2c3d4] Sortant »).</summary>
    public static (string Out, string In) RuleNames(ProgramBlockSetting s)
    {
        string baseName = $"NewGenPeerBlock - Programme {s.Name} [{s.Id}]";
        return (baseName + " Sortant", baseName + " Entrant");
    }

    /// <summary>
    /// Met le pare-feu d'accord avec <paramref name="blocked"/> (les programmes à bloquer maintenant) : ajoute ce qui
    /// manque, retire le reste. Renvoie le nombre de programmes bloqués.
    /// </summary>
    public int Sync(IReadOnlyCollection<ProgramBlockSetting> blocked)
    {
        dynamic policy = CreatePolicy();
        var existing = Names(policy);
        var wanted = blocked.ToDictionary(s => RuleNames(s).Out, s => s);
        var wantedIn = blocked.Select(s => RuleNames(s).In).ToHashSet();

        foreach (string name in existing)
            if (!wanted.ContainsKey(name) && !wantedIn.Contains(name)) policy.Rules.Remove(name);

        foreach (var (outName, s) in wanted)
        {
            var (_, inName) = RuleNames(s);
            if (!existing.Contains(outName)) AddRule(policy, outName, s.Path, DirectionOut);
            if (!existing.Contains(inName)) AddRule(policy, inName, s.Path, DirectionIn);
        }
        return wanted.Count;
    }

    /// <summary>Retire toutes les règles des programmes. Renvoie le nombre de règles retirées.</summary>
    public int RemoveAll()
    {
        dynamic policy = CreatePolicy();
        var names = Names(policy);
        foreach (string name in names) policy.Rules.Remove(name);
        return names.Count;
    }

    public int CountRules() => Names(CreatePolicy()).Count;

    private static dynamic CreatePolicy()
    {
        var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
            ?? throw new InvalidOperationException("API du pare-feu Windows introuvable.");
        return Activator.CreateInstance(type)!;
    }

    private static void AddRule(dynamic policy, string name, string path, int direction)
    {
        dynamic rule = Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule")!)!;
        rule.Name = name;
        rule.Description = "Programme privé d'Internet par NewGenPeerBlock.";
        rule.Grouping = RuleGroup;
        rule.ApplicationName = path;
        rule.Direction = direction;
        rule.Action = ActionBlock;
        rule.Profiles = AllProfiles;
        rule.Enabled = true;
        policy.Rules.Add(rule);
    }

    private static HashSet<string> Names(dynamic policy)
    {
        var names = new HashSet<string>();
        foreach (dynamic rule in policy.Rules)
            if ((string?)rule.Grouping == RuleGroup) names.Add((string)rule.Name);
        return names;
    }
}
