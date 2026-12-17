using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Services;

/// <summary>Baixa o contrato OpenAPI/Swagger do alvo (com a sessão, se houver). Usado por DAST e SQLi Lab.</summary>
public static class ContratoOpenApi
{
    public static async Task<string?> BaixarAsync(HttpClient aHttp, Alvo aAlvo, SessaoAlvo? aSessao, CancellationToken aCt = default)
    {
        var urls = RotaDiscoveryService.MontarUrls(RotaDiscoveryService.MontarBases(aAlvo), aAlvo.SwaggerUrl)
            .Where(u => !u.EndsWith(".html", StringComparison.OrdinalIgnoreCase))
            .Append(aAlvo.BaseRotas + "/v3/api-docs");
        foreach (var url in urls)
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, url);
                if (aSessao != null) req.Headers.TryAddWithoutValidation(aSessao.Cabecalho, aSessao.Valor);
                using var resp = await aHttp.SendAsync(req, aCt);
                if (!resp.IsSuccessStatusCode) continue;
                var corpo = await resp.Content.ReadAsStringAsync(aCt);
                if (corpo.Length < 8_000_000 && corpo.TrimStart().StartsWith('{') && corpo.Contains("\"paths\"")) return corpo;
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { }
        }
        return null;
    }
}
