using System.Net;
using System.Security.Cryptography;
using Microsoft.Extensions.Options;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Services;

public sealed record RespostaRadHttp(
    HttpStatusCode Status, string UrlFinal, IReadOnlyDictionary<string, string> Headers,
    byte[] Corpo, bool Truncado, string Sha256, TimeSpan Duracao, IReadOnlyList<string> Saltos,
    ClassificacaoResposta Classificacao = ClassificacaoResposta.SemBaseline,
    string? ContentType = null,
    ContextoSessao Eixo = ContextoSessao.Anonimo);

public sealed class EscopoSaidaException(string aUrl, string aMotivo)
    : Exception($"Saída bloqueada para {aUrl}: {aMotivo}");

public sealed class HttpEgressOptions
{
    public int MaxBytesAbsoluto { get; set; } = 4 * 1024 * 1024;
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(20);
    public string Versao { get; set; } = "dev";
}

/// <summary>
/// Única porta de saída do RadTest para o alvo. Em ordem: valida escopo (SSRF), segue redirect
/// manualmente revalidando a cada salto (um redirect pode mandar para fora do escopo), aplica
/// teto de bytes (a resposta não derruba a API) e retry em falha transiente (fase 2).
/// Ainda não está plugada nos módulos existentes (Checks/Validacao/Sqli/Arquivos/Recon/Exploracao) —
/// isso é integração módulo a módulo, deliberadamente fora desta fase (ver commit).
/// </summary>
public sealed class RadHttp(IOptions<HttpEgressOptions> aOpts, ILogger<RadHttp> aLogger, BaselineResposta aBaseline)
{
    /// <summary>Bloco A: baseline de soft-404 por alvo (Singleton compartilhado).</summary>
    public BaselineResposta Baseline => aBaseline;

    private const int MaxTentativas = 3;

    /// <summary>
    /// O retry é por requisição HTTP individual (cada salto de redirect tenta até MaxTentativas
    /// vezes antes de desistir) — não reinicia a cadeia de redirects inteira, que já é cara.
    /// </summary>
    public async Task<RespostaRadHttp> EnviarAsync(
        string aUrlBase, RegrasEscopo aEscopo, Func<HttpRequestMessage> aMontar,
        ContextoSessao aEixo, Models.SessaoAlvo aSessao,
        string? aCorrelacao, CancellationToken aCt, int? aAlvoId = null)
    {
        var inicio = DateTime.UtcNow;
        var saltos = new List<string>();
        var url = new Uri(aUrlBase);
        var maxBytes = Math.Min(aEscopo.MaxBytesResposta, aOpts.Value.MaxBytesAbsoluto);

        for (var salto = 0; salto <= aEscopo.MaxSaltosRedirect; salto++)
        {
            var veredito = await EscopoAlvo.ValidarAsync(url, aEscopo, aCt);
            if (!veredito.Permitido)
                throw new EscopoSaidaException(url.ToString(), veredito.Motivo!);

            saltos.Add(url.ToString());

            for (var tentativaHttp = 1; ; tentativaHttp++)
            {
                using var req = aMontar();
                req.RequestUri = url;
                req.Headers.UserAgent.ParseAdd($"RadTestSecurity/{aOpts.Value.Versao}");
                if (aCorrelacao is not null) req.Headers.Add("X-RadTest-Run-Id", aCorrelacao);
                // Bloco B: a identidade do eixo vai em toda requisição (Bearer ou cookies; anônimo = nada).
                SessaoHttp.Aplicar(req.Headers, aSessao);

                using var handler = CriarHandler(aEscopo);
                using var cliente = new HttpClient(handler) { Timeout = aOpts.Value.Timeout };

                HttpResponseMessage resp;
                try
                {
                    resp = await cliente.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, aCt);
                }
                catch (Exception ex) when (tentativaHttp < MaxTentativas && FalhaTransiente.MereceRetry(ex))
                {
                    aLogger.LogWarning(ex, "Tentativa {Tentativa}/{Max} falhou para {Url}, repetindo.",
                        tentativaHttp, MaxTentativas, url);
                    await Task.Delay(FalhaTransiente.Atraso(tentativaHttp), aCt);
                    continue;
                }

                if (tentativaHttp < MaxTentativas && FalhaTransiente.MereceRetry(resp.StatusCode))
                {
                    aLogger.LogWarning("HTTP {Status} de {Url} na tentativa {Tentativa}/{Max}, repetindo.",
                        (int)resp.StatusCode, url, tentativaHttp, MaxTentativas);
                    resp.Dispose();
                    await Task.Delay(FalhaTransiente.Atraso(tentativaHttp), aCt);
                    continue;
                }

                using var _ = resp;
                var redireciona = (int)resp.StatusCode is 301 or 302 or 303 or 307 or 308;
                if (redireciona && resp.Headers.Location is not null && salto < aEscopo.MaxSaltosRedirect)
                {
                    url = resp.Headers.Location.IsAbsoluteUri
                        ? resp.Headers.Location
                        : new Uri(url, resp.Headers.Location);
                    goto proximoSalto;
                }

                var (corpo, truncado) = await LerComTetoAsync(resp, maxBytes, aCt);
                var sha = Convert.ToHexString(SHA256.HashData(corpo)).ToLowerInvariant();
                var tipo = resp.Content.Headers.ContentType?.MediaType;

                // Bloco A: com alvo informado, classifica contra o baseline do alvo.
                // Sem alvo, fica SemBaseline (comportamento anterior intacto).
                var classificacao = aAlvoId is { } alvoId
                    ? aBaseline.Classificar(alvoId, (int)resp.StatusCode, System.Text.Encoding.UTF8.GetString(corpo), tipo)
                    : ClassificacaoResposta.SemBaseline;

                return new RespostaRadHttp(resp.StatusCode, url.ToString(),
                    resp.Headers.ToDictionary(h => h.Key, h => string.Join(", ", h.Value)),
                    corpo, truncado, sha, DateTime.UtcNow - inicio, saltos, classificacao, tipo, aEixo);
            }

            proximoSalto: ;
        }

        throw new EscopoSaidaException(aUrlBase, $"mais de {aEscopo.MaxSaltosRedirect} redirecionamentos");
    }

    private static HttpClientHandler CriarHandler(RegrasEscopo aEscopo)
    {
        var h = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Brotli | DecompressionMethods.Deflate,
            UseCookies = false,
            ServerCertificateCustomValidationCallback = aEscopo.IgnorarCertificado
                ? HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
                : null
        };
        ProxySaida.AplicarEm(h);
        return h;
    }

    private static async Task<(byte[] Corpo, bool Truncado)> LerComTetoAsync(
        HttpResponseMessage aResp, int aMaxBytes, CancellationToken aCt)
    {
        await using var origem = await aResp.Content.ReadAsStreamAsync(aCt);
        using var destino = new MemoryStream();
        var buffer = new byte[81920];
        var truncado = false;
        int lidos;
        while ((lidos = await origem.ReadAsync(buffer, aCt)) > 0)
        {
            if (destino.Length + lidos > aMaxBytes)
            {
                destino.Write(buffer, 0, (int)(aMaxBytes - destino.Length));
                truncado = true;
                break;
            }
            destino.Write(buffer, 0, lidos);
        }
        return (destino.ToArray(), truncado);
    }
}
