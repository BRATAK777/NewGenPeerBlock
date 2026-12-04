using NewGenPeerBlock.Core.Monitoring;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.App.ViewModels;

/// <summary>Une ligne de l'onglet Connexions.</summary>
public sealed class ConnectionViewModel : ObservableObject
{
    private string _state;
    private string _domain = "";

    public ConnectionViewModel(TcpConnectionInfo info, string lists)
    {
        Key = KeyOf(info);
        Process = info.ProcessName;
        ProcessId = info.ProcessId;
        Local = info.LocalAddress.WithPort(info.LocalPort);
        Remote = info.RemoteAddress.WithPort(info.RemotePort);
        RemoteIp = info.RemoteAddress.ToString();
        Lists = lists;
        _state = info.State;
    }

    /// <summary>Identifie une connexion d'un balayage à l'autre.</summary>
    public static string KeyOf(TcpConnectionInfo c) =>
        $"{c.ProcessId}|{c.LocalAddress}:{c.LocalPort}|{c.RemoteAddress}:{c.RemotePort}";

    public string Key { get; }
    public string Process { get; }
    public int ProcessId { get; }
    public string Local { get; }
    public string Remote { get; }
    public string RemoteIp { get; }
    public string Lists { get; }
    public bool IsSuspicious => Lists.Length > 0;
    public string State { get => _state; set => Set(ref _state, value); }

    /// <summary>Le nom de domaine de l'adresse distante, s'il est connu (rempli au fil des relevés).</summary>
    public string Domain { get => _domain; set => Set(ref _domain, value); }
}
