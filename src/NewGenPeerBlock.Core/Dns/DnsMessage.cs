using System.Text;

namespace NewGenPeerBlock.Core.Dns;

/// <summary>
/// Le strict nécessaire du format des messages DNS (RFC 1035) pour un filtre :
/// lire le nom demandé, et fabriquer une réponse « ce domaine n'existe pas ».
///
/// Un message DNS commence par un en-tête de 12 octets (identifiant, drapeaux, nombre de questions
/// et de réponses), suivi de la question : le nom découpé en étiquettes (« 3www7exemple3com0 »),
/// puis le type demandé (A = IPv4, AAAA = IPv6…) et la classe.
/// </summary>
public static class DnsMessage
{
    public const int HeaderLength = 12;

    /// <summary>
    /// Lit le nom et le type d'une requête ordinaire (une seule question). Renvoie faux pour tout le reste
    /// (réponse, mise à jour, message abîmé) : le filtre la transmet alors telle quelle.
    /// </summary>
    /// <param name="questionEnd">Position juste après la question (pour la recopier dans la réponse).</param>
    public static bool TryReadQuestion(ReadOnlySpan<byte> message, out string name, out ushort type, out int questionEnd)
    {
        name = "";
        type = 0;
        questionEnd = 0;
        if (message.Length < HeaderLength) return false;

        bool isResponse = (message[2] & 0x80) != 0;
        int opcode = (message[2] >> 3) & 0x0F;
        int questions = message[4] << 8 | message[5];
        if (isResponse || opcode != 0 || questions != 1) return false;

        var sb = new StringBuilder(64);
        int pos = HeaderLength;
        while (true)
        {
            if (pos >= message.Length) return false;
            int length = message[pos++];
            if (length == 0) break;
            // 63 au plus par étiquette ; les pointeurs de compression (≥ 0xC0) n'ont rien à faire dans une question.
            if (length > 63 || pos + length > message.Length) return false;
            if (sb.Length > 0) sb.Append('.');
            foreach (byte c in message.Slice(pos, length))
                sb.Append((char)(c is >= (byte)'A' and <= (byte)'Z' ? c + 32 : c)); // les noms DNS ignorent la casse
            pos += length;
            if (sb.Length > 253) return false;
        }
        if (pos + 4 > message.Length) return false;

        type = (ushort)(message[pos] << 8 | message[pos + 1]);
        questionEnd = pos + 4;
        name = sb.ToString();
        return true;
    }

    /// <summary>
    /// Réponse « ce domaine n'existe pas » (NXDOMAIN) : même identifiant, même question, aucune adresse.
    /// Le navigateur affiche alors que le site est introuvable, sans même tenter de connexion.
    /// </summary>
    public static byte[] BuildBlockedResponse(ReadOnlySpan<byte> request, int questionEnd) => BuildResponse(request, questionEnd, rcode: 3);

    /// <summary>Réponse « échec du serveur » (SERVFAIL) : aucun serveur DNS d'origine n'a répondu, Windows essaie le suivant.</summary>
    public static byte[] BuildFailureResponse(ReadOnlySpan<byte> request, int questionEnd) => BuildResponse(request, questionEnd, rcode: 2);

    private static byte[] BuildResponse(ReadOnlySpan<byte> request, int questionEnd, byte rcode)
    {
        byte[] response = request[..questionEnd].ToArray();
        response[2] = (byte)(0x80 | (request[2] & 0x79)); // c'est une réponse ; on garde le type d'opération et « récursion demandée »
        response[3] = (byte)(0x80 | rcode);                // « récursion disponible » + code de réponse
        response.AsSpan(6, 6).Clear();                     // aucune réponse, aucune autorité, aucun supplément
        return response;
    }
}
