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

    /// <summary>
    /// Lit une réponse : le nom demandé et les adresses IPv4 (A) et IPv6 (AAAA) obtenues, y compris au bout d'un
    /// alias (www.fbi.gov → CNAME d1234.cloudfront.net → A 13.227.231.73 : on garde www.fbi.gov, le nom demandé).
    /// Faux si ce n'est pas une réponse lisible.
    /// </summary>
    public static bool TryReadAnswers(ReadOnlySpan<byte> message, out string name, out List<System.Net.IPAddress> addresses)
    {
        name = "";
        addresses = [];
        if (message.Length < HeaderLength || (message[2] & 0x80) == 0) return false; // pas une réponse
        int questions = message[4] << 8 | message[5];
        int answers = message[6] << 8 | message[7];
        if (questions != 1) return false;

        // La question : même format qu'une requête, lue avec TryReadQuestion sur une copie marquée « requête ».
        byte[] asQuery = message.ToArray();
        asQuery[2] &= 0x7F;
        if (!TryReadQuestion(asQuery, out name, out _, out int pos)) return false;

        for (int i = 0; i < answers; i++)
        {
            if (!SkipName(message, ref pos) || pos + 10 > message.Length) return false;
            int type = message[pos] << 8 | message[pos + 1];
            int length = message[pos + 8] << 8 | message[pos + 9];
            pos += 10;
            if (pos + length > message.Length) return false;
            if ((type == 1 && length == 4) || (type == 28 && length == 16))
                addresses.Add(new System.Net.IPAddress(message.Slice(pos, length)));
            pos += length;
        }
        return true;
    }

    /// <summary>
    /// Passe un nom dans une réponse : des étiquettes terminées par 0, ou un pointeur de compression (2 octets
    /// commençant par 11 en binaire) vers un nom déjà écrit plus haut dans le message.
    /// </summary>
    private static bool SkipName(ReadOnlySpan<byte> message, ref int pos)
    {
        while (pos < message.Length)
        {
            int length = message[pos];
            if (length == 0) { pos++; return true; }
            if ((length & 0xC0) == 0xC0) { pos += 2; return pos <= message.Length; }
            if (length > 63) return false;
            pos += 1 + length;
        }
        return false;
    }

    private static byte[] BuildResponse(ReadOnlySpan<byte> request, int questionEnd, byte rcode)
    {
        byte[] response = request[..questionEnd].ToArray();
        response[2] = (byte)(0x80 | (request[2] & 0x79)); // c'est une réponse ; on garde le type d'opération et « récursion demandée »
        response[3] = (byte)(0x80 | rcode);                // « récursion disponible » + code de réponse
        response.AsSpan(6, 6).Clear();                     // aucune réponse, aucune autorité, aucun supplément
        return response;
    }
}
