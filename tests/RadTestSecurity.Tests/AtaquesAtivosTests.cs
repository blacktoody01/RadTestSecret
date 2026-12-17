using System.Net;
using System.Text;
using RadTestSecurity.Api.Checks;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Tests;

/// <summary>
/// Frente 2 — ataques ativos não destrutivos. Testa as funções puras de detecção (AnaliseInjecao)
/// e, de ponta a ponta com uma API falsa, os checks que usam o HttpClient injetado (LFI e erro verboso).
/// </summary>
public class AtaquesAtivosTests
{
    // ─── Open redirect ──────────────────────────────────────────

    [Theory]
    [InlineData("https://rts-redir-canario.example/rts", true)]
    [InlineData("http://rts-redir-canario.example", true)]
    [InlineData("//rts-redir-canario.example/x", true)]                         // protocolo-relativo
    [InlineData("/painel", false)]                                              // caminho local
    [InlineData("https://meusite.local/go?u=https://rts-redir-canario.example", false)] // canário só num parâmetro
    [InlineData("https://rts-redir-canario.example@evil.local/", false)]        // userinfo: host real é evil.local
    [InlineData("", false)]
    [InlineData(null, false)]
    public void Open_redirect_so_quando_o_destino_e_o_host_externo(string? aLocation, bool aEsperado)
        => Assert.Equal(aEsperado, AnaliseInjecao.RedirecionaParaHostExterno(aLocation));

    // ─── Path traversal / LFI ───────────────────────────────────

    [Theory]
    [InlineData("root:x:0:0:root:/root:/bin/bash", true)]
    [InlineData("daemon:x:1:1:daemon:/usr/sbin", true)]
    [InlineData("; for 16-bit app support\r\n[fonts]\r\n[extensions]", true)]
    [InlineData("""{"erro":"não encontrado"}""", false)]
    [InlineData("<!DOCTYPE html><html>root e x</html>", false)]                 // texto solto, sem o formato do passwd
    public void Detecta_assinatura_de_arquivo_de_sistema(string aCorpo, bool aEsperado)
        => Assert.Equal(aEsperado, AnaliseInjecao.ContemAssinaturaLfi(aCorpo));

    // ─── Erro verboso / stack trace ─────────────────────────────

    [Theory]
    [InlineData("   at System.String.Substring(Int32 startIndex)", true)]
    [InlineData("Server Error in '/' Application. Runtime Error", true)]
    [InlineData("System.NullReferenceException: Object reference not set", true)]
    [InlineData("An unhandled exception occurred while processing the request", true)]
    [InlineData("""{"errors":{"Nome":["obrigatório"]},"status":400}""", false)]
    [InlineData("", false)]
    public void Detecta_stack_trace_exposto(string aCorpo, bool aEsperado)
        => Assert.Equal(aEsperado, AnaliseInjecao.ExpoeStackTrace(aCorpo));

    // ─── XSS refletido (marcador sem encoding) ──────────────────

    [Fact]
    public void Xss_quando_o_marcador_volta_cru_no_html()
    {
        var bruto = AnaliseInjecao.MarcadorXssBruto("rtsx-ab12cd34");
        Assert.Equal("<rtsx-ab12cd34>", bruto);
        Assert.True(AnaliseInjecao.RefletiuSemEncoding($"<div>eco: {bruto}</div>", bruto));
    }

    [Fact]
    public void Nao_e_xss_quando_o_marcador_vem_escapado()
        => Assert.False(AnaliseInjecao.RefletiuSemEncoding("<div>&lt;rtsx-ab12cd34&gt;</div>",
            AnaliseInjecao.MarcadorXssBruto("rtsx-ab12cd34")));

    [Theory]
    [InlineData("text/html", "", true)]
    [InlineData("application/json", "{}", false)]
    [InlineData(null, "<!DOCTYPE html><html></html>", true)]
    [InlineData("application/json", """{"x":"<html>"}""", false)]
    public void Reconhece_resposta_html(string? aTipo, string aCorpo, bool aEsperado)
        => Assert.Equal(aEsperado, AnaliseInjecao.EhRespostaHtml(aTipo, aCorpo));

    // ─── SSTI ───────────────────────────────────────────────────

    [Fact]
    public void Ssti_quando_o_template_avalia_7x7()
    {
        var esperado = AnaliseInjecao.EsperadoSsti("rtss-ab12cd34");
        Assert.Equal("rtss-ab12cd3449", esperado);
        Assert.True(AnaliseInjecao.AvaliouExpressao($"<p>rtss-ab12cd3449</p>", esperado));
        // só refletiu o payload, não avaliou:
        Assert.False(AnaliseInjecao.AvaliouExpressao("<p>rtss-ab12cd34{{7*7}}</p>", esperado));
    }

    [Fact]
    public void Payloads_ssti_cobrem_os_motores_comuns()
    {
        var p = AnaliseInjecao.PayloadsSsti("rtss-x").ToList();
        Assert.Contains("rtss-x{{7*7}}", p);
        Assert.Contains("rtss-x${7*7}", p);
    }

    // ─── Escalonamento de privilégio ────────────────────────────

    [Theory]
    [InlineData("/api/admin/usuarios", true)]
    [InlineData("/api/gestao/config", true)]
    [InlineData("/api/produtos", false)]
    public void Reconhece_rota_de_admin(string aCaminho, bool aEsperado)
        => Assert.Equal(aEsperado, AnaliseInjecao.EhRotaAdmin(aCaminho));

    [Theory]
    [InlineData("/api/admin/usuarios", "Critical")]
    [InlineData("/api/perfis", "Critical")]
    [InlineData("/api/relatorios", "High")]
    public void Impacto_do_escalonamento_por_rota(string aCaminho, string aEsperado)
        => Assert.Equal(aEsperado, AnaliseInjecao.ImpactoEscalonamento(aCaminho));

    [Theory]
    [InlineData(200, """[{"id":1},{"id":2}]""", true)]
    [InlineData(200, "<!DOCTYPE html><html>shell da SPA</html>", false)]        // 200 com HTML não é dado
    [InlineData(403, """{"erro":"negado"}""", false)]
    [InlineData(200, "[]", false)]
    [InlineData(200, "{}", false)]
    public void Abriu_com_dados_exige_json_util(int aStatus, string aCorpo, bool aEsperado)
        => Assert.Equal(aEsperado, AnaliseInjecao.AbriuComDados(aStatus, aCorpo));

    [Fact]
    public void Escalonamento_quando_perfil_restrito_abre_outra_rota_de_admin()
    {
        // A é negado em R1 (restrição comprovada) mas abre R2; B abre as duas.
        var obs = new List<AnaliseInjecao.AcessoRota>
        {
            new("/api/admin/config", PerfilAAbriu: false, PerfilBAbriu: true),
            new("/api/admin/dashboard", PerfilAAbriu: true, PerfilBAbriu: true),
        };
        var r = AnaliseInjecao.EscalonamentosVerticais(obs);
        Assert.Equal(("/api/admin/dashboard", "A"), Assert.Single(r));
    }

    [Fact]
    public void Sem_fronteira_observada_nao_afirma_escalonamento()
    {
        // Os dois abrem tudo: não há restrição comprovada em nenhum perfil.
        var obs = new List<AnaliseInjecao.AcessoRota>
        {
            new("/api/admin/x", true, true),
            new("/api/admin/y", true, true),
        };
        Assert.Empty(AnaliseInjecao.EscalonamentosVerticais(obs));
    }

    [Fact]
    public void Ambos_bloqueados_nao_geram_falso_positivo()
    {
        var obs = new List<AnaliseInjecao.AcessoRota>
        {
            new("/api/admin/x", false, false),
            new("/api/admin/y", false, false),
        };
        Assert.Empty(AnaliseInjecao.EscalonamentosVerticais(obs));
    }

    // ─── Registro dos novos checks ──────────────────────────────

    [Fact]
    public void Registro_inclui_os_novos_checks()
    {
        var codigos = CheckRuleRegistry.ObterTodos().Select(c => c.Codigo).ToList();
        Assert.Contains("API-08", codigos);
        Assert.Contains("API-09", codigos);
        Assert.Contains("API-10", codigos);
        Assert.Equal(3, CheckRuleRegistry.ObterPorCodigos(["API-08", "API-09", "API-10"]).Count);
    }

    // ─── Ponta a ponta: checks que usam o HttpClient injetado ───

    private sealed class HandlerFalso(Func<HttpRequestMessage, (HttpStatusCode, string)> aResponder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage aReq, CancellationToken aCt)
        {
            var (status, corpo) = aResponder(aReq);
            return Task.FromResult(new HttpResponseMessage(status)
            {
                Content = new StringContent(corpo, Encoding.UTF8, "application/json")
            });
        }
    }

    private static Alvo AlvoComRotaAtaque(string aAmbiente) => new()
    {
        UrlBase = "http://alvo.teste",
        Ambiente = aAmbiente,
        Rotas = [new AlvoRota { Metodo = "GET", Caminho = "/api/busca", TipoRota = "Publica", PermiteAtaque = true }],
    };

    [Fact]
    public async Task Lfi_reprova_quando_le_etc_passwd()
    {
        var handler = new HandlerFalso(req =>
            req.RequestUri!.Query.Contains("passwd") || req.RequestUri.Query.Contains("win.ini")
                ? (HttpStatusCode.OK, "root:x:0:0:root:/root:/bin/bash")
                : (HttpStatusCode.OK, """{"ok":true}"""));
        using var http = new HttpClient(handler);

        var r = await new LfiCheck().ExecutarAsync(AlvoComRotaAtaque("Homolog"), http);

        Assert.Equal(StatusControle.Falhou, r.Status);
        Assert.Contains("root:x:", r.Evidencia);
    }

    [Fact]
    public async Task Lfi_passa_quando_nada_vaza()
    {
        using var http = new HttpClient(new HandlerFalso(_ => (HttpStatusCode.OK, """{"ok":true}""")));
        var r = await new LfiCheck().ExecutarAsync(AlvoComRotaAtaque("Homolog"), http);
        Assert.Equal(StatusControle.Passou, r.Status);
    }

    [Fact]
    public async Task Erro_verboso_reprova_fora_de_dev()
    {
        using var http = new HttpClient(new HandlerFalso(_ =>
            (HttpStatusCode.InternalServerError, "System.NullReferenceException: Object reference not set\n   at App.Foo()")));
        var r = await new ErroVerbosoCheck().ExecutarAsync(AlvoComRotaAtaque("Homolog"), http);
        Assert.Equal(StatusControle.Falhou, r.Status);
    }

    [Fact]
    public async Task Erro_verboso_e_so_aviso_em_dev()
    {
        using var http = new HttpClient(new HandlerFalso(_ =>
            (HttpStatusCode.InternalServerError, "System.NullReferenceException: Object reference not set\n   at App.Foo()")));
        var r = await new ErroVerbosoCheck().ExecutarAsync(AlvoComRotaAtaque("Dev"), http);
        Assert.Equal(StatusControle.Aviso, r.Status);
    }

    [Fact]
    public async Task Erro_verboso_passa_com_problem_details_limpo()
    {
        using var http = new HttpClient(new HandlerFalso(_ =>
            (HttpStatusCode.BadRequest, """{"errors":{"id":["inválido"]},"status":400}""")));
        var r = await new ErroVerbosoCheck().ExecutarAsync(AlvoComRotaAtaque("Homolog"), http);
        Assert.Equal(StatusControle.Passou, r.Status);
    }
}
