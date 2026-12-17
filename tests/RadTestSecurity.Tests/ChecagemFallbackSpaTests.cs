using System.Net;
using System.Text;
using RadTestSecurity.Api.Checks;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Tests;

/// <summary>
/// Reproduz o Controle Entrega: API .NET atrás de um SPA no IIS com catch-all
/// (index.html 200 para qualquer caminho que não existe). Antes, API-02/API-03/FRT-01
/// liam esse index.html como "rota aberta sem login".
/// </summary>
public class ChecagemFallbackSpaTests
{
    private const string Shell =
        "<!DOCTYPE html><html lang=\"pt-BR\"><head><title>Entrega</title></head><body><div id=\"root\"></div></body></html>";

    private static readonly (string Metodo, string Caminho)[] RotasEntrega =
    [
        ("POST", "/api/autorizacao/validar"),
        ("GET", "/api/cargas/{id}"),
        ("GET", "/api/cargas"),
        ("PUT", "/api/cargas/{id}"),
        ("GET", "/api/cargas/proximo"),
    ];

    // ---------- SondaRota ----------

    [Theory]
    [InlineData("/api/cargas/{id}", "/api/cargas/1")]
    [InlineData("/api/x/{id:int}/itens", "/api/x/1/itens")]
    [InlineData("/api/x/:id", "/api/x/1")]
    [InlineData("api/y", "/api/y")]
    [InlineData("/api/agenda/10:30", "/api/agenda/10:30")]
    public void Preencher_troca_placeholder_por_amostra(string aCaminho, string aEsperado) =>
        Assert.Equal(aEsperado, SondaRota.Preencher(aCaminho));

    // ---------- API-02 ----------

    [Fact]
    public async Task Api02_spa_com_catch_all_e_api_protegida_passa()
    {
        var servidor = new ServidorFalso(ControleEntrega);
        using var http = new HttpClient(servidor);

        var r = await new AuthRequired401Check().ExecutarAsync(Alvo(RotasEntrega), http);

        Assert.Equal(StatusControle.Passou, r.Status);
        Assert.DoesNotContain(servidor.Pedidos, p => p.Contains("%7B") || p.Contains('{'));   // {id} preenchido
        Assert.DoesNotContain("GET /api/autorizacao/validar", servidor.Pedidos);               // rota só-POST não leva GET
        Assert.Contains("GET /api/cargas/1", servidor.Pedidos);
    }

    [Fact]
    public async Task Api02_rota_que_devolve_dado_sem_token_falha()
    {
        using var http = new HttpClient(new ServidorFalso(r =>
            r.RequestUri!.AbsolutePath == "/api/cargas" ? Json("""[{"id":1,"cliente":"Fulano"}]""") : ControleEntrega(r)));

        var r = await new AuthRequired401Check().ExecutarAsync(Alvo(RotasEntrega), http);

        Assert.Equal(StatusControle.Falhou, r.Status);
        Assert.Contains("/api/cargas → 200", r.Evidencia);
    }

    [Fact]
    public async Task Api02_rota_cadastrada_que_cai_no_front_e_ignorada()
    {
        var rotas = RotasEntrega.Append(("GET", "/api/rota-antiga")).ToArray();
        using var http = new HttpClient(new ServidorFalso(ControleEntrega));

        var r = await new AuthRequired401Check().ExecutarAsync(Alvo(rotas), http);

        Assert.Equal(StatusControle.Passou, r.Status);
        Assert.Contains("/api/rota-antiga → página do front", r.Evidencia);
    }

    [Fact]
    public async Task Api02_todas_caindo_no_front_vira_aviso_e_nao_falha()
    {
        using var http = new HttpClient(new ServidorFalso(_ => Html(Shell)));

        var r = await new AuthRequired401Check().ExecutarAsync(Alvo(RotasEntrega), http);

        Assert.Equal(StatusControle.Aviso, r.Status);
    }

    // ---------- API-03 ----------

    [Fact]
    public async Task Api03_pula_rota_do_front_e_testa_numa_rota_protegida()
    {
        var rotas = new[] { ("GET", "/api/rota-antiga") }.Concat(RotasEntrega).ToArray();
        using var http = new HttpClient(new ServidorFalso(ControleEntrega));

        var r = await new TokenInvalido401Check().ExecutarAsync(Alvo(rotas), http);

        Assert.Equal(StatusControle.Passou, r.Status);
    }

    [Fact]
    public async Task Api03_token_forjado_aceito_numa_rota_protegida_falha()
    {
        using var http = new HttpClient(new ServidorFalso(r =>
        {
            if (r.RequestUri!.AbsolutePath != "/api/cargas") return ControleEntrega(r);
            return r.Headers.Authorization?.Parameter == TokenInvalido401Check.TokenForjado
                ? Json("""[{"id":1}]""")
                : new HttpResponseMessage(HttpStatusCode.Unauthorized);
        }));

        var r = await new TokenInvalido401Check().ExecutarAsync(Alvo(RotasEntrega), http);

        Assert.Equal(StatusControle.Falhou, r.Status);
        Assert.Contains("alg=none", r.Detalhe);
    }

    // ---------- FRT-01 ----------

    [Fact]
    public async Task Frt01_so_rotas_de_api_e_pulado_nao_falha()
    {
        using var http = new HttpClient(new ServidorFalso(ControleEntrega));

        var r = await new PaginaAutenticadaRedirectCheck().ExecutarAsync(Alvo(RotasEntrega), http);

        Assert.Equal(StatusControle.Pulado, r.Status);
    }

    [Fact]
    public async Task Frt01_pagina_que_e_o_shell_do_spa_passa()
    {
        using var http = new HttpClient(new ServidorFalso(ControleEntrega));

        var r = await new PaginaAutenticadaRedirectCheck().ExecutarAsync(Alvo(("GET", "/painel/cargas")), http);

        Assert.Equal(StatusControle.Passou, r.Status);
        Assert.Contains("SPA", r.Detalhe);
    }

    [Fact]
    public async Task Frt01_pagina_que_redireciona_para_login_passa()
    {
        using var http = new HttpClient(new ServidorFalso(r => r.RequestUri!.AbsolutePath == "/painel"
            ? new HttpResponseMessage(HttpStatusCode.Found) { Headers = { Location = new Uri("/login", UriKind.Relative) } }
            : new HttpResponseMessage(HttpStatusCode.NotFound)));

        var r = await new PaginaAutenticadaRedirectCheck().ExecutarAsync(Alvo(("GET", "/painel")), http);

        Assert.Equal(StatusControle.Passou, r.Status);
    }

    [Fact]
    public async Task Frt01_pagina_renderizada_com_conteudo_sem_login_falha()
    {
        using var http = new HttpClient(new ServidorFalso(r => r.RequestUri!.AbsolutePath == "/painel"
            ? Html("<html><body>Cargas de hoje: cliente Fulano</body></html>")
            : new HttpResponseMessage(HttpStatusCode.NotFound)));   // sem catch-all: não é SPA

        var r = await new PaginaAutenticadaRedirectCheck().ExecutarAsync(Alvo(("GET", "/painel")), http);

        Assert.Equal(StatusControle.Falhou, r.Status);
    }

    // ---------- HTTP-07 ----------

    [Theory]
    [InlineData("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'", StatusControle.Passou)]
    [InlineData("default-src 'self'; script-src 'self' 'unsafe-inline'", StatusControle.Aviso)]
    [InlineData("default-src 'self' 'unsafe-inline'", StatusControle.Aviso)]
    [InlineData("script-src 'self' 'unsafe-inline' 'nonce-abc123'", StatusControle.Passou)]
    public async Task Http07_olha_o_unsafe_inline_da_diretiva_de_script(string aCsp, StatusControle aEsperado)
    {
        using var http = new HttpClient(new ServidorFalso(_ =>
        {
            var res = Html(Shell);
            res.Headers.TryAddWithoutValidation("Content-Security-Policy", aCsp);
            return res;
        }));

        var r = await new CspCheck().ExecutarAsync(Alvo(), http);

        Assert.Equal(aEsperado, r.Status);
    }

    // ---------- apoio ----------

    /// <summary>Controle Entrega real: API exige JWT; qualquer outro caminho devolve o index.html do SPA.</summary>
    private static HttpResponseMessage ControleEntrega(HttpRequestMessage aReq)
    {
        var caminho = aReq.RequestUri!.AbsolutePath;
        if (aReq.Method == HttpMethod.Get && caminho is "/api/cargas" or "/api/cargas/1" or "/api/cargas/proximo")
            return new HttpResponseMessage(HttpStatusCode.Unauthorized);
        if (aReq.Method == HttpMethod.Post && caminho == "/api/autorizacao/validar")
            return new HttpResponseMessage(HttpStatusCode.Unauthorized);
        return Html(Shell);
    }

    private static Alvo Alvo(params (string Metodo, string Caminho)[] aRotas) => new()
    {
        Nome = "Controle Entrega",
        UrlBase = "http://alvo.test",
        Rotas = aRotas.Select(r => new AlvoRota { Metodo = r.Metodo, Caminho = r.Caminho, TipoRota = "Autenticada" }).ToList(),
    };

    private static HttpResponseMessage Html(string aCorpo) =>
        new(HttpStatusCode.OK) { Content = new StringContent(aCorpo, Encoding.UTF8, "text/html") };

    private static HttpResponseMessage Json(string aCorpo) =>
        new(HttpStatusCode.OK) { Content = new StringContent(aCorpo, Encoding.UTF8, "application/json") };

    private sealed class ServidorFalso(Func<HttpRequestMessage, HttpResponseMessage> aResponder) : HttpMessageHandler
    {
        public List<string> Pedidos { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage aReq, CancellationToken aCt)
        {
            Pedidos.Add($"{aReq.Method} {aReq.RequestUri!.AbsolutePath}");
            return Task.FromResult(aResponder(aReq));
        }
    }
}
