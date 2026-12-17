using System.Text.RegularExpressions;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Workers;

namespace RadTestSecurity.Api.Checks;

/// <summary>
/// Sonda as rotas cadastradas sem cair nas três armadilhas que geravam falso positivo na Checagem:
/// placeholder literal (<c>/api/cargas/{id}</c>), método errado (GET numa rota só POST) e o
/// fallback do SPA — o servidor devolve o index.html (200) para qualquer caminho que não existe,
/// o que parecia "rota aberta sem login".
/// </summary>
internal static class SondaRota
{
    /// <summary>Caminho que certamente não existe: o que o servidor devolver aqui é o fallback.</summary>
    internal const string CaminhoInexistente = "/__radtest_inexistente_7f3a";

    internal sealed record Resposta(int Status, string? MediaType, string Corpo, bool Redirecionou);

    /// <summary>Troca placeholders de rota (<c>{id}</c>, <c>{id:int}</c>, <c>:id</c>) por um valor de amostra.</summary>
    internal static string Preencher(string aCaminho)
    {
        var c = string.IsNullOrWhiteSpace(aCaminho) ? "/" : aCaminho.Trim();
        if (!c.StartsWith('/')) c = "/" + c;
        c = Regex.Replace(c, @"\{[^}]+\}", "1");
        return Regex.Replace(c, @"(?<=/):[A-Za-z_]\w*", "1");
    }

    internal static bool EhRotaDeApi(string aCaminho) =>
        aCaminho.StartsWith("/api/", StringComparison.OrdinalIgnoreCase)
        || aCaminho.Equals("/api", StringComparison.OrdinalIgnoreCase);

    internal static string Url(Alvo aAlvo, string aCaminho) => aAlvo.UrlBase.TrimEnd('/') + aCaminho;

    /// <summary>
    /// Rotas GET autenticadas que dá para sondar só com leitura (sem arquivo estático).
    /// As sem placeholder vêm primeiro: são as que menos dependem de um id existir.
    /// </summary>
    internal static List<AlvoRota> GetsAutenticados(Alvo aAlvo, Func<string, bool>? aFiltro = null) =>
        aAlvo.Rotas
            .Where(r => r.TipoRota == "Autenticada"
                        && string.Equals(r.Metodo, "GET", StringComparison.OrdinalIgnoreCase)
                        && !ValidacaoJobWorker.EhArquivoEstatico(r.Caminho)
                        && (aFiltro == null || aFiltro(r.Caminho)))
            .OrderBy(r => r.Caminho.Contains('{') || r.Caminho.Contains("/:") ? 1 : 0)
            .ToList();

    internal static async Task<Resposta> GetAsync(HttpClient aClient, string aUrl, string? aBearer, CancellationToken aCt)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, aUrl);
        if (aBearer != null)
            req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", aBearer);

        using var res = await aClient.SendAsync(req, aCt);
        var corpo = await res.Content.ReadAsStringAsync(aCt);
        var status = (int)res.StatusCode;
        // O cliente da Checagem segue redirect: se a URL final mudou de caminho, houve redirect (ex.: para /login).
        var urlFinal = res.RequestMessage?.RequestUri ?? req.RequestUri!;
        var redirecionou = status is >= 300 and < 400 || !MesmoCaminho(urlFinal, req.RequestUri!);
        return new(status, res.Content.Headers.ContentType?.MediaType, corpo, redirecionou);
    }

    /// <summary>
    /// Assinatura do fallback: o corpo que o servidor devolve para um caminho inexistente.
    /// Só existe se ele responder 2xx com HTML (SPA com catch-all); senão é <c>null</c>.
    /// </summary>
    internal static async Task<string?> CapturarFallbackAsync(HttpClient aClient, Alvo aAlvo, CancellationToken aCt)
    {
        try
        {
            var r = await GetAsync(aClient, Url(aAlvo, CaminhoInexistente), null, aCt);
            return r.Status is >= 200 and < 300 && EhHtml(r) ? Normalizar(r.Corpo) : null;
        }
        catch (HttpRequestException)
        {
            return null;
        }
    }

    internal static bool EhHtml(Resposta aResposta)
    {
        if (aResposta.MediaType?.Contains("html", StringComparison.OrdinalIgnoreCase) == true) return true;
        var inicio = aResposta.Corpo.TrimStart();
        return inicio.StartsWith("<!doctype html", StringComparison.OrdinalIgnoreCase)
               || inicio.StartsWith("<html", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// A resposta é a página do front (fallback do SPA), não a rota respondendo de verdade:
    /// é igual ao que volta para um caminho inexistente, ou é HTML numa rota /api
    /// (a API nunca devolve dado em HTML).
    /// </summary>
    internal static bool EhFallback(Resposta aResposta, string aCaminho, string? aAssinatura)
    {
        if (aResposta.Status is < 200 or >= 300 || !EhHtml(aResposta)) return false;
        if (aAssinatura != null && Normalizar(aResposta.Corpo) == aAssinatura) return true;
        return EhRotaDeApi(aCaminho);
    }

    /// <summary>Tira o que muda a cada requisição (nonce de CSP) para comparar páginas.</summary>
    private static string Normalizar(string aCorpo) =>
        Regex.Replace(aCorpo, "nonce=\"[^\"]*\"", "").Trim();

    private static bool MesmoCaminho(Uri aA, Uri aB) =>
        string.Equals(aA.AbsolutePath.TrimEnd('/'), aB.AbsolutePath.TrimEnd('/'), StringComparison.OrdinalIgnoreCase);
}
