using System.IO;
using System.Net.Http;

namespace NewGenPeerBlock.App.ViewModels;

/// <summary>Téléchargement des listes : un nouvel essai si le réseau flanche, et des erreurs en clair.</summary>
public static class Downloads
{
    private static readonly TimeSpan RetryPause = TimeSpan.FromSeconds(2);

    /// <summary>Réessaie une fois après une coupure ou un serveur qui ne répond pas.</summary>
    public static async Task<T> WithRetryAsync<T>(Func<Task<T>> download)
    {
        try
        {
            return await download();
        }
        catch (Exception ex) when (IsTransient(ex))
        {
            await Task.Delay(RetryPause);
            return await download();
        }
    }

    public static bool IsDownloadError(Exception ex) => ex is HttpRequestException or TaskCanceledException or IOException;

    private static bool IsTransient(Exception ex) =>
        ex is TaskCanceledException || ex is HttpRequestException { StatusCode: null } || ex is HttpRequestException { StatusCode: >= System.Net.HttpStatusCode.InternalServerError };

    /// <summary>Le texte affiché dans la colonne « État » d'une liste en échec.</summary>
    public static string Describe(Exception ex) => ex switch
    {
        TaskCanceledException =>
            "Échec : le serveur n'a pas répondu à temps (connexion lente, ou serveur bloqué par une liste cochée ?). L'ancienne version est gardée.",
        HttpRequestException { StatusCode: { } code } =>
            $"Échec : le serveur a répondu {(int)code} ({code}). L'ancienne version est gardée.",
        HttpRequestException =>
            "Échec : connexion au serveur impossible. L'ancienne version est gardée.",
        _ => "Échec : " + ex.Message,
    };
}
