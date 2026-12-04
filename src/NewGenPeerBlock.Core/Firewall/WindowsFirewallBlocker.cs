using System.Security.Principal;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Core.Firewall;

/// <summary>
/// Applique le blocage avec le pare-feu Windows au lieu d'un driver noyau
/// (le choix de PeerBlock, difficile à maintenir et à signer).
///
/// On passe par l'API COM officielle du pare-feu (HNetCfg.FwPolicy2) :
/// pas de script PowerShell généré, donc pas de risque d'injection, et c'est
/// bien plus rapide. Toutes nos règles portent le groupe "NewGenPeerBlock",
/// ce qui permet de les retrouver et de les supprimer proprement.
///
/// Les règles restent actives même quand l'application est fermée.
/// Créer ou supprimer des règles demande les droits administrateur.
/// </summary>
public sealed class WindowsFirewallBlocker
{
    public const string RuleGroup = "NewGenPeerBlock";

    /// <summary>Adresses par règle : le pare-feu accepte plus, mais les grosses règles sont lentes à éditer.</summary>
    public const int AddressesPerRule = 1000;

    // Constantes de l'API pare-feu (icftypes.h).
    private const int ActionBlock = 0;
    private const int DirectionIn = 1;
    private const int DirectionOut = 2;
    private const int AllProfiles = 0x7FFFFFFF;
    private const int ProtocolTcp = 6;
    private const int ProtocolUdp = 17;

    public static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    /// <summary>Remplace nos règles par un nouveau jeu couvrant <paramref name="ranges"/>. Renvoie le nombre de règles créées.</summary>
    public int Apply(RangeSet ranges) => Apply(new IpSet(ranges, RangeSet6.Empty));

    /// <summary>
    /// Pareil en IPv4 + IPv6 : les règles IPv6 sont séparées ("Sortant IPv6 001"…).
    /// <paramref name="progress"/> reçoit (règles traitées, total) : anciennes supprimées puis nouvelles créées.
    /// <paramref name="allowed"/> : ports distants laissés passer en sortie (« Autoriser le web ») ; la règle sortante
    /// de chaque bloc devient alors deux règles, TCP et UDP, qui bloquent tous les autres ports.
    /// </summary>
    public int Apply(IpSet ranges, IProgress<(int Done, int Total)>? progress = null, AllowedPorts? allowed = null)
    {
        var outgoing = OutgoingRules(allowed ?? AllowedPorts.None);
        dynamic policy = CreatePolicy();
        List<string> old = OurRuleNames(policy);
        var v4 = ranges.V4.Ranges.Select(r => r.ToFirewallString()).Chunk(AddressesPerRule).ToList();
        var v6 = ranges.V6.Ranges.Select(r => r.ToFirewallString()).Chunk(AddressesPerRule).ToList();
        int total = old.Count + (outgoing.Count + 1) * (v4.Count + v6.Count);
        int done = 0;
        Action tick = () => progress?.Report((++done, total)); // une variable : l'API COM est appelée en "dynamic"

        progress?.Report((0, total));
        foreach (string name in old)
        {
            policy.Rules.Remove(name);
            tick();
        }
        return AddRules(policy, "", v4, outgoing, tick) + AddRules(policy, "IPv6 ", v6, outgoing, tick);
    }

    /// <summary>Une règle sortante à créer pour chaque bloc d'adresses : protocole et ports distants (null = tous).</summary>
    private sealed record OutgoingRule(string Label, int? Protocol, string? RemotePorts);

    /// <summary>
    /// Sans port autorisé : une règle, tous protocoles. Sinon une règle TCP et une règle UDP qui excluent les ports
    /// autorisés (une règle de blocage l'emporte toujours sur une autorisation : il faut que le blocage les laisse de côté).
    /// Les entrants ne changent pas : les réponses d'une connexion sortante autorisée passent déjà.
    /// </summary>
    private static List<OutgoingRule> OutgoingRules(AllowedPorts allowed)
    {
        if (allowed.IsEmpty) return [new OutgoingRule("", null, null)];
        var rules = new List<OutgoingRule>();
        foreach (var (label, protocol, ports) in new[] { ("TCP ", ProtocolTcp, allowed.Tcp), ("UDP ", ProtocolUdp, allowed.Udp) })
        {
            if (ports.Count == 0) { rules.Add(new OutgoingRule(label, protocol, null)); continue; }
            string blocked = AllowedPorts.Complement(ports);
            if (blocked.Length > 0) rules.Add(new OutgoingRule(label, protocol, blocked)); // vide : tous les ports autorisés
        }
        return rules;
    }

    private static int AddRules(dynamic policy, string label, List<string[]> chunks, List<OutgoingRule> outgoing, Action tick)
    {
        for (int i = 0; i < chunks.Count; i++)
        {
            string joined = string.Join(",", chunks[i]);
            foreach (var rule in outgoing)
            {
                AddRule(policy, $"NewGenPeerBlock - Sortant {rule.Label}{label}{i + 1:000}", DirectionOut, joined, rule.Protocol, rule.RemotePorts);
                tick();
            }
            AddRule(policy, $"NewGenPeerBlock - Entrant {label}{i + 1:000}", DirectionIn, joined);
            tick();
        }
        return chunks.Count * (outgoing.Count + 1);
    }

    /// <summary>
    /// Supprime toutes les règles NewGenPeerBlock. Renvoie le nombre de règles supprimées.
    /// <paramref name="progress"/> reçoit (supprimées, total) après chaque règle : pour la barre de chargement.
    /// </summary>
    public int RemoveAll(IProgress<(int Done, int Total)>? progress = null) => RemoveAll(CreatePolicy(), progress);

    /// <summary>Nombre de règles NewGenPeerBlock présentes (lecture possible sans droits admin).</summary>
    public int CountRules() => OurRuleNames(CreatePolicy()).Count;

    private static dynamic CreatePolicy()
    {
        var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2")
            ?? throw new InvalidOperationException("API du pare-feu Windows introuvable.");
        return Activator.CreateInstance(type)!;
    }

    private static void AddRule(dynamic policy, string name, int direction, string remoteAddresses, int? protocol = null, string? remotePorts = null)
    {
        var type = Type.GetTypeFromProgID("HNetCfg.FWRule")!;
        dynamic rule = Activator.CreateInstance(type)!;
        rule.Name = name;
        rule.Description = "Règle générée par NewGenPeerBlock (threat intelligence).";
        rule.Grouping = RuleGroup;
        rule.Direction = direction;
        rule.Action = ActionBlock;
        rule.Profiles = AllProfiles;
        rule.RemoteAddresses = remoteAddresses;
        if (protocol is int p) rule.Protocol = p;              // le protocole d'abord : Windows refuse des ports sans lui
        if (remotePorts is not null) rule.RemotePorts = remotePorts;
        rule.Enabled = true;
        policy.Rules.Add(rule);
    }

    private static int RemoveAll(dynamic policy, IProgress<(int Done, int Total)>? progress = null)
    {
        List<string> names = OurRuleNames(policy);
        progress?.Report((0, names.Count));
        for (int i = 0; i < names.Count; i++)
        {
            policy.Rules.Remove(names[i]);
            progress?.Report((i + 1, names.Count));
        }
        return names.Count;
    }

    private static List<string> OurRuleNames(dynamic policy)
    {
        var names = new List<string>();
        foreach (dynamic rule in policy.Rules)
        {
            if ((string?)rule.Grouping == RuleGroup) names.Add((string)rule.Name);
        }
        return names;
    }
}
