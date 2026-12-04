using NewGenPeerBlock.Core.Firewall;

namespace NewGenPeerBlock.Tests;

public class ProgramScheduleTests
{
    // Le 4 décembre 2026 est un vendredi.
    private static DateTime Fri(int h, int m = 0) => new(2026, 12, 4, h, m, 0);
    private static DateTime Sat(int h, int m = 0) => new(2026, 12, 5, h, m, 0);
    private static DateTime Mon(int h, int m = 0) => new(2026, 12, 7, h, m, 0);

    private static ProgramBlockSetting Game(string from, string to, ScheduleDays days = ScheduleDays.Every) =>
        new() { Path = @"C:\Jeux\jeu.exe", Scheduled = true, From = from, To = to, Days = days };

    [Fact]
    public void Reads_times_written_in_several_ways()
    {
        Assert.True(ProgramSchedule.TryParseTime("22:00", out var t) && t == new TimeSpan(22, 0, 0));
        Assert.True(ProgramSchedule.TryParseTime("7h30", out t) && t == new TimeSpan(7, 30, 0));
        Assert.True(ProgramSchedule.TryParseTime("7h", out t) && t == new TimeSpan(7, 0, 0));
        Assert.True(ProgramSchedule.TryParseTime(" 9 ", out t) && t == new TimeSpan(9, 0, 0));
        Assert.False(ProgramSchedule.TryParseTime("24:00", out _));
        Assert.False(ProgramSchedule.TryParseTime("12:75", out _));
        Assert.False(ProgramSchedule.TryParseTime("midi", out _));
        Assert.Equal("07:00", ProgramSchedule.Normalize("7h"));
    }

    [Fact]
    public void Always_blocked_unless_disabled()
    {
        var s = new ProgramBlockSetting { Path = @"C:\a.exe" };
        Assert.True(ProgramSchedule.IsBlocked(s, Fri(12)));
        s.Enabled = false;
        Assert.False(ProgramSchedule.IsBlocked(s, Fri(12)));
    }

    [Fact]
    public void Daytime_range()
    {
        var s = Game("08:00", "17:30");
        Assert.False(ProgramSchedule.IsBlocked(s, Fri(7, 59)));
        Assert.True(ProgramSchedule.IsBlocked(s, Fri(8)));
        Assert.True(ProgramSchedule.IsBlocked(s, Fri(17, 29)));
        Assert.False(ProgramSchedule.IsBlocked(s, Fri(17, 30))); // la fin n'est pas comprise
    }

    [Fact]
    public void Night_range_goes_past_midnight()
    {
        var s = Game("22:00", "07:00");
        Assert.True(ProgramSchedule.IsBlocked(s, Fri(23)));
        Assert.True(ProgramSchedule.IsBlocked(s, Sat(3)));
        Assert.False(ProgramSchedule.IsBlocked(s, Sat(7)));
        Assert.False(ProgramSchedule.IsBlocked(s, Fri(21, 59)));
    }

    [Fact]
    public void A_night_belongs_to_the_day_it_starts()
    {
        var school = Game("22:00", "07:00", ScheduleDays.Weekdays);
        Assert.True(ProgramSchedule.IsBlocked(school, Fri(23)));   // vendredi soir : oui (la nuit commence un jour de semaine)
        Assert.True(ProgramSchedule.IsBlocked(school, Sat(6)));    // donc samedi matin jusqu'à 7 h aussi
        Assert.False(ProgramSchedule.IsBlocked(school, Sat(23)));  // samedi soir : non
        Assert.False(ProgramSchedule.IsBlocked(school, Mon(6)));   // lundi matin : la nuit a commencé dimanche
        Assert.True(ProgramSchedule.IsBlocked(school, Mon(22)));

        var weekend = Game("10:00", "12:00", ScheduleDays.Weekend);
        Assert.True(ProgramSchedule.IsBlocked(weekend, Sat(11)));
        Assert.False(ProgramSchedule.IsBlocked(weekend, Fri(11)));
    }

    [Fact]
    public void Broken_or_empty_ranges_never_block()
    {
        Assert.False(ProgramSchedule.IsValid(Game("08:00", "08:00")));
        Assert.False(ProgramSchedule.IsValid(Game("huit heures", "09:00")));
        Assert.False(ProgramSchedule.IsBlocked(Game("huit heures", "09:00"), Fri(8)));
        Assert.True(ProgramSchedule.IsValid(new ProgramBlockSetting { Path = "x" }));
    }

    [Fact]
    public void Describes_and_names_rules()
    {
        Assert.Equal("Toujours", ProgramSchedule.Describe(new ProgramBlockSetting()));
        Assert.Equal("22:00 → 07:00, du lundi au vendredi", ProgramSchedule.Describe(Game("22:00", "07:00", ScheduleDays.Weekdays)));
        var s = new ProgramBlockSetting { Id = "a1b2c3d4", Path = @"C:\Program Files\qBittorrent\qbittorrent.exe" };
        Assert.Equal("qbittorrent", s.Name);
        Assert.Equal(("NewGenPeerBlock - Programme qbittorrent [a1b2c3d4] Sortant", "NewGenPeerBlock - Programme qbittorrent [a1b2c3d4] Entrant"),
                     ProgramFirewall.RuleNames(s));
    }
}
