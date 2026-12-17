using System.Net;
using System.Net.Sockets;

namespace RadTestSecurity.Api.Services;

/// <summary>
/// Separa falha do alvo de falha de rede/infra. 5xx, 408, 429 e exceção de socket
/// merecem retry; 4xx de negócio não — repetir um 404 ou 401 só demora mais para
/// chegar ao mesmo resultado.
/// </summary>
public static class FalhaTransiente
{
    public static bool MereceRetry(HttpStatusCode aStatus) =>
        (int)aStatus >= 500 || aStatus is HttpStatusCode.RequestTimeout or HttpStatusCode.TooManyRequests;

    public static bool MereceRetry(Exception aEx) => aEx is
        HttpRequestException or TaskCanceledException or IOException or SocketException;

    /// <summary>Backoff exponencial com jitter: 500ms, 1s, 2s... + até 250ms de ruído.</summary>
    public static TimeSpan Atraso(int aTentativa) =>
        TimeSpan.FromMilliseconds(500 * Math.Pow(2, aTentativa - 1) + Random.Shared.Next(0, 250));
}
