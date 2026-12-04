using System.Buffers.Binary;
using System.Diagnostics;
using System.Runtime.InteropServices;
using NewGenPeerBlock.Core.Net;

namespace NewGenPeerBlock.Core.Monitoring;

/// <summary>Une connexion TCP active de la machine.</summary>
public sealed record TcpConnectionInfo(
    int ProcessId,
    string ProcessName,
    NetAddress LocalAddress,
    int LocalPort,
    NetAddress RemoteAddress,
    int RemotePort,
    string State);

/// <summary>
/// Liste les connexions TCP IPv4 et IPv6 avec le processus propriétaire, comme
/// "netstat -ano". On appelle directement l'API Windows GetExtendedTcpTable
/// (iphlpapi.dll) : c'est rapide et ça ne demande pas les droits admin.
/// </summary>
public sealed class ConnectionMonitor
{
    private const int AfInet = 2;
    private const int AfInet6 = 23;

    /// <summary>MIB_TCP6ROW_OWNER_PID : adresses de 16 octets + identifiants de zone.</summary>
    private const int Tcp6RowSize = 56;
    private const int TcpTableOwnerPidAll = 5;
    private const uint ErrorInsufficientBuffer = 122;

    [StructLayout(LayoutKind.Sequential)]
    private struct MibTcpRowOwnerPid
    {
        public uint State;
        public uint LocalAddr;
        public uint LocalPort;
        public uint RemoteAddr;
        public uint RemotePort;
        public uint OwningPid;
    }

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(
        IntPtr pTcpTable, ref int pdwSize, [MarshalAs(UnmanagedType.Bool)] bool bOrder,
        int ulAf, int tableClass, uint reserved);

    // Cache PID → nom de processus, pour ne pas interroger Windows à chaque balayage.
    private readonly Dictionary<int, string> _processNames = [];

    public IReadOnlyList<TcpConnectionInfo> GetActiveConnections()
    {
        var rows = ReadTable(AfInet, Marshal.SizeOf<MibTcpRowOwnerPid>(), ParseRow4)
            .Concat(ReadTable(AfInet6, Tcp6RowSize, ParseRow6));
        var result = new List<TcpConnectionInfo>();
        var seenPids = new HashSet<int>();

        foreach (var row in rows)
        {
            if (row.Remote.IsUnspecified) continue; // socket en écoute, pas de distant
            seenPids.Add(row.Pid);
            result.Add(new TcpConnectionInfo(row.Pid, GetProcessName(row.Pid),
                row.Local, row.LocalPort, row.Remote, row.RemotePort, StateName(row.State)));
        }

        // Oublie les processus terminés (un PID peut être réutilisé plus tard).
        foreach (int pid in _processNames.Keys.Where(p => !seenPids.Contains(p)).ToList())
            _processNames.Remove(pid);

        return result;
    }

    private readonly record struct Row(int Pid, NetAddress Local, int LocalPort, NetAddress Remote, int RemotePort, uint State);

    private static Row ParseRow4(IntPtr ptr)
    {
        var row = Marshal.PtrToStructure<MibTcpRowOwnerPid>(ptr);
        // L'API renvoie les adresses en ordre réseau : on les remet dans notre format.
        return new Row((int)row.OwningPid,
            NetAddress.V4(BinaryPrimitives.ReverseEndianness(row.LocalAddr)), NetworkPort(row.LocalPort),
            NetAddress.V4(BinaryPrimitives.ReverseEndianness(row.RemoteAddr)), NetworkPort(row.RemotePort),
            row.State);
    }

    /// <summary>
    /// Ligne IPv6 lue octet par octet : LocalAddr[16], LocalScopeId, LocalPort,
    /// RemoteAddr[16], RemoteScopeId, RemotePort, State, OwningPid.
    /// </summary>
    private static Row ParseRow6(IntPtr ptr)
    {
        var bytes = new byte[Tcp6RowSize];
        Marshal.Copy(ptr, bytes, 0, Tcp6RowSize);
        uint U32(int offset) => BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(offset));
        return new Row((int)U32(52),
            NetAddress.V6(IPv6.FromBytes(bytes.AsSpan(0, 16))), NetworkPort(U32(20)),
            NetAddress.V6(IPv6.FromBytes(bytes.AsSpan(24, 16))), NetworkPort(U32(44)),
            U32(48));
    }

    private static List<Row> ReadTable(int family, int rowSize, Func<IntPtr, Row> parse)
    {
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, true, family, TcpTableOwnerPidAll, 0);

        // La table peut grossir entre deux appels : on réessaie quelques fois.
        for (int attempt = 0; attempt < 5; attempt++)
        {
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try
            {
                uint error = GetExtendedTcpTable(buffer, ref size, true, family, TcpTableOwnerPidAll, 0);
                if (error == ErrorInsufficientBuffer) continue;
                if (error != 0) throw new InvalidOperationException($"GetExtendedTcpTable a échoué (code {error}).");

                int count = Marshal.ReadInt32(buffer);
                var rows = new List<Row>(count);
                for (int i = 0; i < count; i++)
                    rows.Add(parse(buffer + 4 + i * rowSize));
                return rows;
            }
            finally
            {
                Marshal.FreeHGlobal(buffer);
            }
        }
        return [];
    }

    /// <summary>Le port est stocké sur 2 octets en ordre réseau dans un DWORD.</summary>
    private static int NetworkPort(uint value) => (int)(((value & 0xFF) << 8) | ((value >> 8) & 0xFF));

    private string GetProcessName(int pid)
    {
        if (_processNames.TryGetValue(pid, out var name)) return name;

        name = pid switch
        {
            0 => "(connexion fermée)", // TIME_WAIT : Windows ne sait plus quel processus l'avait ouverte
            4 => "System",
            _ => TryGetName(pid),
        };
        _processNames[pid] = name;
        return name;
    }

    private static string TryGetName(int pid)
    {
        try
        {
            using var process = Process.GetProcessById(pid);
            return process.ProcessName;
        }
        catch (ArgumentException)
        {
            return "(terminé)";
        }
        catch (InvalidOperationException)
        {
            return "(inconnu)";
        }
    }

    private static string StateName(uint state) => state switch
    {
        1 => "Fermée",
        2 => "Écoute",
        3 => "SYN envoyé",
        4 => "SYN reçu",
        5 => "Établie",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "Fermeture",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "Supprimée",
        _ => state.ToString(),
    };
}
