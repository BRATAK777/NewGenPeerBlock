using System.Globalization;
using System.Text;
using NewGenPeerBlock.Core.Firewall;
using NewGenPeerBlock.Core.Monitoring;

namespace NewGenPeerBlock.Core.Reports;

/// <summary>Un pays de la carte du rapport : code ISO, nom, contour au format SVG (le même que les chemins WPF).</summary>
public sealed record MapShape(string Code, string Name, string Path);

/// <summary>Ce que le rapport raconte. Tout est copié au moment de l'export : le rapport est une photo.</summary>
public sealed class ReportInput
{
    public required DateTime Now { get; init; }
    public required PacketStats Stats { get; init; }
    public IReadOnlyList<Detection> Detections { get; init; } = [];
    public bool ProtectionActive { get; init; }

    /// <summary>Les listes cochées (« level1 », « IPsum »…).</summary>
    public IReadOnlyList<string> ActiveLists { get; init; } = [];

    public ulong BlockedAddresses { get; init; }
    public int BlockedDomains { get; init; }

    /// <summary>« TCP 80, 443 · UDP 443 », ou vide.</summary>
    public string AllowedPorts { get; init; } = "";

    public string Version { get; init; } = "";

    /// <summary>« US » → « États-Unis ».</summary>
    public Func<string, string> CountryName { get; init; } = code => code;

    /// <summary>Les contours de la carte (vide : pas de carte, le classement des pays reste).</summary>
    public IReadOnlyList<MapShape> Map { get; init; } = [];
}

/// <summary>
/// Le rapport « d'une page » du tableau de bord : un seul fichier HTML, sans script ni ressource externe
/// (il s'ouvre hors ligne, se joint à un mail, s'imprime en PDF depuis le navigateur).
///
/// Sécurité : les noms de domaine, de programmes et de plages viennent du réseau ou des listes téléchargées.
/// Ils sont tous échappés (<see cref="E"/>) : un domaine comme <c>&lt;script&gt;…</c> s'affiche, il ne s'exécute pas.
/// La page interdit de toute façon les scripts (Content-Security-Policy).
/// </summary>
public static class HtmlReport
{
    public const int DaysShown = 14;
    public const int DetectionsShown = 50;
    public const double MapWidth = 720, MapHeight = 288;

    private static readonly CultureInfo Fr = CultureInfo.GetCultureInfo("fr-FR");

    public static string Build(ReportInput r)
    {
        var s = r.Stats;
        var html = new StringBuilder(64 * 1024);
        html.Append($$"""
            <!DOCTYPE html>
            <html lang="fr">
            <head>
            <meta charset="utf-8">
            <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
            <meta name="viewport" content="width=device-width, initial-scale=1">
            <title>Rapport NewGenPeerBlock du {{Date(r.Now)}}</title>
            <style>{{Css}}</style>
            </head>
            <body>
            <header>
              <div>
                <h1>Rapport de protection</h1>
                <p class="muted">NewGenPeerBlock {{E(r.Version)}} · généré le {{r.Now.ToString("dddd d MMMM yyyy 'à' HH:mm", Fr)}}</p>
              </div>
              <span class="badge {{(r.ProtectionActive ? "on" : "off")}}">{{(r.ProtectionActive ? "Protection active" : "Protection désactivée")}}</span>
            </header>
            """);

        // ---- Chiffres clés ----
        html.Append("<section class=\"tiles\">");
        Tile(html, "Paquets bloqués", N(s.Total), s.Since is DateTime since ? $"depuis le {Date(since)}" : "rien de bloqué pour l'instant");
        Tile(html, "Adresses visées", N(s.DistinctAddresses), "adresses distantes différentes");
        Tile(html, "Programmes touchés", N(s.DistinctProcesses), "qui ont essayé de joindre une IP listée");
        Tile(html, "Alertes", N(r.Detections.Count), "connexions passées vers une IP listée");
        html.Append("</section>");

        // ---- Réglages au moment du rapport ----
        html.Append("<section class=\"card\"><h2>Réglages</h2><dl>");
        Row(html, "Listes d'IP cochées", r.ActiveLists.Count == 0 ? "aucune" : string.Join(", ", r.ActiveLists));
        Row(html, "Adresses bloquées par le pare-feu", r.ProtectionActive ? N(r.BlockedAddresses) + " adresses IPv4" : "aucune (protection désactivée)");
        if (r.BlockedDomains > 0) Row(html, "Domaines bloqués par le filtre DNS", N(r.BlockedDomains));
        Row(html, "Ports laissés passer", r.AllowedPorts.Length == 0 ? "aucun : tout est bloqué vers les adresses listées" : r.AllowedPorts);
        html.Append("</dl></section>");

        // ---- Par jour ----
        var days = s.PerDay(r.Now, DaysShown);
        html.Append($"<section class=\"card\"><h2>Paquets bloqués par jour <span class=\"muted\">({DaysShown} derniers jours)</span></h2>");
        DayChart(html, days);
        var protocols = s.Protocols();
        if (protocols.Count > 0)
            html.Append("<p class=\"muted\">").Append(E(string.Join(" · ", protocols.Select(p => $"{p.Name} {N(p.Count)}"))))
                .Append($" — {N(s.Outgoing)} sortant(s), {N(s.Total - s.Outgoing)} entrant(s)</p>");
        html.Append("</section>");

        // ---- Carte ----
        if (r.Map.Count > 0 || s.Countries.Count > 0)
        {
            html.Append("<section class=\"card\"><h2>Pays des adresses bloquées</h2>");
            if (r.Map.Count > 0) WorldMap(html, r);
            html.Append("<p class=\"muted\">Pays du titulaire de chaque bloc d'adresses, d'après les registres Internet (RIPE NCC, ARIN, APNIC, LACNIC, AFRINIC) : " +
                        "un hébergeur américain peut avoir des serveurs ailleurs.</p></section>");
        }

        // ---- Classements ----
        html.Append("<section class=\"grid\">");
        Top(html, "Pays", s.TopCountries(10).Select(c => (r.CountryName(c.Name), c.Count)).ToList());
        Top(html, "Domaines", s.TopDomains(10));
        Top(html, "Listes", s.TopLists(10));
        Top(html, "Plages", s.TopRanges(10));
        Top(html, "Programmes", s.TopProcesses(10));
        html.Append("</section>");

        // ---- Alertes ----
        html.Append("<section class=\"card\"><h2>Alertes <span class=\"muted\">(connexions ouvertes vers une adresse listée)</span></h2>");
        if (r.Detections.Count == 0)
        {
            html.Append("<p class=\"muted\">Aucune alerte. Quand la protection est active, c'est le résultat attendu : le pare-feu arrête ces connexions avant qu'elles s'ouvrent.</p>");
        }
        else
        {
            html.Append("<table><thead><tr><th>Date</th><th>Programme</th><th>Destination</th><th>Domaine</th><th>Listes</th></tr></thead><tbody>");
            foreach (var d in r.Detections.Take(DetectionsShown))
                html.Append("<tr><td class=\"nowrap\">").Append(E(d.Time.ToString("dd/MM HH:mm:ss", Fr)))
                    .Append("</td><td>").Append(E(d.ProcessName))
                    .Append("</td><td class=\"mono\">").Append(E(d.Destination))
                    .Append("</td><td>").Append(E(d.Domain))
                    .Append("</td><td>").Append(E(d.Lists)).Append("</td></tr>");
            html.Append("</tbody></table>");
            if (r.Detections.Count > DetectionsShown)
                html.Append($"<p class=\"muted\">… et {N(r.Detections.Count - DetectionsShown)} autre(s), dans detections.csv.</p>");
        }
        html.Append("</section>");

        html.Append("""
            <footer class="muted">
              Les adresses bloquées viennent du journal du pare-feu Windows. Contours des pays : Natural Earth (domaine public).
              Ce rapport ne contient que des compteurs et les alertes : aucun contenu de page web, aucun mot de passe.
            </footer>
            </body>
            </html>
            """);
        return html.ToString();
    }

    /// <summary>« 1er décembre 2026 », « 4 décembre 2026 ».</summary>
    public static string Date(DateTime date) =>
        (date.Day == 1 ? "1er" : date.Day.ToString(Fr)) + date.ToString(" MMMM yyyy", Fr);

    /// <summary>« Rapport NewGenPeerBlock 2026-12-04.html ».</summary>
    public static string FileName(DateTime now) => $"Rapport NewGenPeerBlock {now:yyyy-MM-dd}.html";

    /// <summary>
    /// Échappe un texte pour le HTML : les cinq caractères qui peuvent ouvrir une balise ou sortir d'un attribut
    /// (&amp; &lt; &gt; " '). Les accents restent tels quels (le fichier est en UTF-8).
    /// </summary>
    public static string E(string? text)
    {
        if (string.IsNullOrEmpty(text)) return "";
        var sb = new StringBuilder(text.Length + 16);
        foreach (char c in text)
            sb.Append(c switch
            {
                '&' => "&amp;",
                '<' => "&lt;",
                '>' => "&gt;",
                '"' => "&quot;",
                '\'' => "&#39;",
                _ => c.ToString(),
            });
        return sb.ToString();
    }

    private static string N(long value) => value.ToString("N0", Fr);
    private static string N(ulong value) => value.ToString("N0", Fr);

    private static void Tile(StringBuilder html, string label, string value, string note) =>
        html.Append($"<div class=\"tile\"><div class=\"muted\">{E(label)}</div><div class=\"big\">{E(value)}</div><div class=\"muted small\">{E(note)}</div></div>");

    private static void Row(StringBuilder html, string label, string value) =>
        html.Append($"<dt>{E(label)}</dt><dd>{E(value)}</dd>");

    /// <summary>Barres en SVG, une par jour, avec le nombre au survol (élément title) et sous la barre la plus haute.</summary>
    private static void DayChart(StringBuilder html, IReadOnlyList<(DateTime Day, int Count)> days)
    {
        const double w = 720, h = 160, top = 18, bottom = 22;
        int max = Math.Max(1, days.Max(d => d.Count));
        double slot = w / days.Count, bar = Math.Min(28, slot - 6);
        html.Append($"<svg class=\"chart\" viewBox=\"0 0 {w} {h}\" role=\"img\" aria-label=\"Paquets bloqués par jour\">");
        html.Append(F($"<line x1=\"0\" y1=\"{h - bottom}\" x2=\"{w}\" y2=\"{h - bottom}\" class=\"axis\"/>"));
        int peak = days.Select((d, i) => (d.Count, i)).Max().i;
        for (int i = 0; i < days.Count; i++)
        {
            var (day, count) = days[i];
            double height = count == 0 ? 0 : Math.Max(3, (h - top - bottom) * count / max);
            double x = i * slot + (slot - bar) / 2, y = h - bottom - height;
            string label = day.ToString("ddd d", Fr);
            html.Append("<g>");
            html.Append(F($"<rect x=\"{x:0.#}\" y=\"{top}\" width=\"{bar:0.#}\" height=\"{h - top - bottom}\" class=\"hit\"/>"));
            if (count > 0) html.Append(F($"<path d=\"{RoundedTop(x, y, bar, height, 4)}\" class=\"bar\"/>"));
            html.Append($"<title>{E(day.ToString("dddd d MMMM", Fr))} : {N(count)} paquet(s) bloqué(s)</title>");
            if (i == peak && count > 0)
                html.Append(F($"<text x=\"{x + bar / 2:0.#}\" y=\"{y - 5:0.#}\" class=\"value\">{N(count)}</text>"));
            if (i % 2 == (days.Count - 1) % 2)
                html.Append(F($"<text x=\"{x + bar / 2:0.#}\" y=\"{h - 6}\" class=\"label\">{E(label)}</text>"));
            html.Append("</g>");
        }
        html.Append("</svg>");
    }

    /// <summary>Un rectangle aux coins du haut arrondis, posé sur l'axe.</summary>
    private static string RoundedTop(double x, double y, double w, double h, double r)
    {
        r = Math.Min(r, Math.Min(w / 2, h));
        return F($"M{x:0.##},{y + h:0.##} V{y + r:0.##} Q{x:0.##},{y:0.##} {x + r:0.##},{y:0.##} H{x + w - r:0.##} Q{x + w:0.##},{y:0.##} {x + w:0.##},{y + r:0.##} V{y + h:0.##} Z");
    }

    /// <summary>Même échelle que le tableau de bord : une seule couleur, opacité logarithmique de 0,25 à 1.</summary>
    private static void WorldMap(StringBuilder html, ReportInput r)
    {
        var counts = r.Stats.Countries;
        int max = counts.Count == 0 ? 1 : Math.Max(1, counts.Values.Max());
        html.Append(F($"<svg class=\"map\" viewBox=\"0 0 {MapWidth} {MapHeight}\" role=\"img\" aria-label=\"Carte des pays des adresses bloquées\">"));
        foreach (var shape in r.Map)
        {
            int count = counts.GetValueOrDefault(shape.Code);
            string tip = count == 0 ? $"{shape.Name} : rien de bloqué" : $"{shape.Name} : {N(count)} paquet(s) bloqué(s)";
            if (count == 0)
                html.Append("<path class=\"land\" d=\"").Append(E(shape.Path)).Append("\"><title>").Append(E(tip)).Append("</title></path>");
            else
            {
                double level = 0.25 + 0.75 * Math.Log(1 + count) / Math.Log(1 + max);
                html.Append(F($"<path class=\"hot\" fill-opacity=\"{level:0.##}\" d=\"")).Append(E(shape.Path))
                    .Append("\"><title>").Append(E(tip)).Append("</title></path>");
            }
        }
        html.Append("</svg>");
    }

    private static void Top(StringBuilder html, string title, IReadOnlyList<(string Name, int Count)> rows)
    {
        html.Append($"<div class=\"card\"><h2>{E(title)}</h2>");
        if (rows.Count == 0)
        {
            html.Append("<p class=\"muted\">Rien pour l'instant.</p></div>");
            return;
        }
        double max = Math.Max(1, rows[0].Count);
        html.Append("<table class=\"top\">");
        foreach (var (name, count) in rows)
            html.Append("<tr><td class=\"name\">").Append(E(name))
                .Append(F($"<div class=\"meter\"><div style=\"width:{100 * count / max:0.#}%\"></div></div>"))
                .Append("</td><td class=\"num\">").Append(N(count)).Append("</td></tr>");
        html.Append("</table></div>");
    }

    /// <summary>Nombres avec un point décimal (SVG, CSS), quelle que soit la langue de Windows.</summary>
    private static string F(FormattableString text) => text.ToString(CultureInfo.InvariantCulture);

    private const string Css = """
        :root { --bg:#f6f7fb; --panel:#fff; --ink:#111827; --muted:#5b6475; --line:#e3e6ee; --accent:#2563eb; --land:#e8ebf2; --ok:#15803d; --off:#b45309; }
        @media (prefers-color-scheme: dark) {
          :root { --bg:#0f1420; --panel:#161d2c; --ink:#e7ebf3; --muted:#9aa4b8; --line:#26304a; --accent:#5b8cff; --land:#1d2638; --ok:#4ade80; --off:#fbbf24; }
        }
        * { box-sizing:border-box; }
        body { margin:0 auto; max-width:1000px; padding:32px 24px; background:var(--bg); color:var(--ink);
               font:14px/1.5 "Segoe UI Variable Text","Segoe UI",system-ui,sans-serif; }
        header { display:flex; justify-content:space-between; align-items:center; gap:16px; margin-bottom:20px; }
        h1 { font:600 28px/1.2 "Segoe UI Variable Display","Segoe UI",sans-serif; margin:0; }
        h2 { font-size:15px; font-weight:600; margin:0 0 10px; }
        .muted { color:var(--muted); font-weight:400; }
        .small { font-size:12px; }
        .badge { padding:6px 14px; border-radius:999px; font-weight:600; border:1px solid currentColor; white-space:nowrap; }
        .badge.on { color:var(--ok); } .badge.off { color:var(--off); }
        .card, .tile { background:var(--panel); border:1px solid var(--line); border-radius:14px; padding:14px 16px; break-inside:avoid; }
        section { margin-bottom:12px; }
        .tiles { display:grid; grid-template-columns:repeat(4,1fr); gap:10px; }
        .big { font:600 30px/1.2 "Segoe UI Variable Display","Segoe UI",sans-serif; margin:2px 0; }
        .grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(300px,1fr)); gap:10px; }
        dl { display:grid; grid-template-columns:max-content 1fr; gap:4px 20px; margin:0; }
        dt { color:var(--muted); } dd { margin:0; }
        svg { width:100%; height:auto; display:block; }
        .axis { stroke:var(--line); stroke-width:1; }
        .bar { fill:var(--accent); }
        .hit { fill:transparent; }
        g:hover .bar { opacity:.8; }
        .label, .value { font-size:11px; text-anchor:middle; fill:var(--muted); }
        .value { fill:var(--ink); font-weight:600; }
        .land { fill:var(--land); stroke:var(--panel); stroke-width:.5; }
        .hot { fill:var(--accent); stroke:var(--panel); stroke-width:.5; }
        table { width:100%; border-collapse:collapse; }
        th { text-align:left; font-weight:600; color:var(--muted); border-bottom:1px solid var(--line); padding:6px 8px; }
        td { border-bottom:1px solid var(--line); padding:6px 8px; vertical-align:top; overflow-wrap:anywhere; }
        .top td { border:0; padding:4px 0; }
        .top .num { text-align:right; padding-left:12px; font-variant-numeric:tabular-nums; width:1%; white-space:nowrap; }
        .meter { height:4px; border-radius:2px; background:var(--land); margin-top:3px; }
        .meter div { height:4px; border-radius:2px; background:var(--accent); }
        .mono { font-family:Consolas,monospace; font-size:13px; }
        .nowrap { white-space:nowrap; }
        footer { margin-top:20px; font-size:12px; }
        @media (max-width:700px) { .tiles { grid-template-columns:repeat(2,1fr); } }
        @media print { body { background:#fff; padding:0; } .card,.tile { border-color:#ccc; } }
        """;
}
