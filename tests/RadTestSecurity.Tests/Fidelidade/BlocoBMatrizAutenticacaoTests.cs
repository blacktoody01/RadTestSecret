using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using RadTestSecurity.Api.Checks;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Workers;
using SessaoAlvo = RadTestSecurity.Api.Models.SessaoAlvo;

namespace RadTestSecurity.Tests.Fidelidade;

/// <summary>Bloco B — matriz de autenticação (eixos Anonimo / PerfilA / PerfilB).</summary>
public class BlocoBMatrizAutenticacaoTests
{
    private const string TokenA = "token-perfil-a";

    /// <summary>Login falso: perfil 1 = Bearer, perfil 2 = cookie. Pode falhar nas primeiras N chamadas.</summary>
    private sealed class LoginFalso(int aFalhasPerfilA = 0) : ILoginAlvoPerfis
    {
        private int _falhasRestantes = aFalhasPerfilA;
        public List<int> Chamadas { get; } = [];

        public Task<SessaoAlvo?> EntrarAsync(int aAlvoId, int aPerfil, CancellationToken aCt)
        {
            Chamadas.Add(aPerfil);
            if (aPerfil == 1 && _falhasRestantes-- > 0) return Task.FromResult<SessaoAlvo?>(null);
            return Task.FromResult<SessaoAlvo?>(aPerfil == 1
                ? new SessaoAlvo(TokenA, new Dictionary<string, string>())
                : new SessaoAlvo(null, new Dictionary<string, string> { ["sid"] = "perfil-b" }));
        }
    }

    /// <summary>Controle que só registra que identidade chegou ao servidor.</summary>
    private sealed class ControleQuemSouEu : ICheckRule
    {
        public string Codigo => "TST-01";
        public string Nome => "Quem sou eu";
        public string Categoria => "Teste";

        public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
        {
            var corpo = await aClient.GetStringAsync(aAlvo.UrlBase + "/eu", aCt);
            return new(Codigo, Nome, Categoria, corpo == "anonimo" ? StatusControle.Falhou : StatusControle.Passou, corpo);
        }
    }

    /// <summary>Servidor que responde com a identidade recebida (Bearer, cookie ou anônimo).</summary>
    private static SiteFalso SiteQueEcoaIdentidade() => new(req =>
    {
        var auth = req.Headers["Authorization"];
        var cookie = req.Headers["Cookie"];
        var quem = auth != null ? auth : cookie != null ? "cookie:" + cookie : "anonimo";
        return SiteFalso.Texto(200, "text/plain", quem);
    }, _ => new Dictionary<string, string> { ["X-Content-Type-Options"] = "nosniff" });

    private static (ContextoExecucao Ctx, LoginFalso Login) NovoContexto(NivelAgressividade aNivel, int aFalhasPerfilA = 0)
    {
        var login = new LoginFalso(aFalhasPerfilA);
        var provider = new ServiceCollection().AddSingleton<ILoginAlvoPerfis>(login).BuildServiceProvider();
        return (new ContextoExecucao(10, 3, aNivel, provider), login);
    }

    private static Alvo AlvoDo(SiteFalso aSite) => new() { Id = 3, Nome = "lab", UrlBase = aSite.Base.TrimEnd('/'), HealthPath = "/health" };

    [Fact]
    public async Task Controle_roda_3x_e_gera_3_linhas_com_eixos_distintos()
    {
        using var site = SiteQueEcoaIdentidade();
        var (ctx, _) = NovoContexto(NivelAgressividade.Completo);

        var linhas = await ChecagemPorEixo.ExecutarAsync(new ControleQuemSouEu(), AlvoDo(site), 42, ctx, true,
            ChecagemPorEixo.ClienteDoEixo, CancellationToken.None);

        Assert.Equal(3, linhas.Count);
        Assert.Equal(["Anonimo", "PerfilA", "PerfilB"], linhas.Select(l => l.Eixo));
        Assert.All(linhas, l => Assert.Equal(42, l.RunCheckagemId));
        Assert.Equal("anonimo", linhas[0].Detalhe);
        Assert.Equal("Bearer " + TokenA, linhas[1].Detalhe);
        Assert.Equal("cookie:sid=perfil-b", linhas[2].Detalhe);
        Assert.Equal(3, site.Requisicoes);
    }

    [Fact]
    public async Task Sem_credencial_cadastrada_PerfilA_sai_NaoAplicavel_sem_tentar_login()
    {
        using var site = SiteQueEcoaIdentidade();
        var (ctx, login) = NovoContexto(NivelAgressividade.Completo);

        var linhas = await ChecagemPorEixo.ExecutarAsync(new ControleQuemSouEu(), AlvoDo(site), 1, ctx, false,
            ChecagemPorEixo.ClienteDoEixo, CancellationToken.None);

        var a = Assert.Single(linhas, l => l.Eixo == "PerfilA");
        Assert.Equal("NaoAplicavel", a.Status);
        Assert.Equal("sem credencial", a.NaoAplicavelMotivo);
        Assert.Equal("NaoAplicavel", Assert.Single(linhas, l => l.Eixo == "PerfilB").Status);
        Assert.Equal("Falhou", Assert.Single(linhas, l => l.Eixo == "Anonimo").Status);
        Assert.Empty(login.Chamadas);
    }

    [Fact]
    public async Task Nivel_Passivo_marca_os_perfis_como_NaoAplicavel()
    {
        using var site = SiteQueEcoaIdentidade();
        var (ctx, login) = NovoContexto(NivelAgressividade.Passivo);

        var linhas = await ChecagemPorEixo.ExecutarAsync(new ControleQuemSouEu(), AlvoDo(site), 1, ctx, true,
            ChecagemPorEixo.ClienteDoEixo, CancellationToken.None);

        Assert.Equal("nível Passivo", Assert.Single(linhas, l => l.Eixo == "PerfilA").NaoAplicavelMotivo);
        Assert.Empty(login.Chamadas);
    }

    [Fact]
    public async Task Login_falha_uma_vez_eixo_NaoAplicavel_e_modulo_continua()
    {
        using var site = SiteQueEcoaIdentidade();
        var (ctx, _) = NovoContexto(NivelAgressividade.Completo, aFalhasPerfilA: 1);
        var alvo = AlvoDo(site);

        var primeiro = await ChecagemPorEixo.ExecutarAsync(new ControleQuemSouEu(), alvo, 1, ctx, true,
            ChecagemPorEixo.ClienteDoEixo, CancellationToken.None);
        var segundo = await ChecagemPorEixo.ExecutarAsync(new ControleQuemSouEu(), alvo, 1, ctx, true,
            ChecagemPorEixo.ClienteDoEixo, CancellationToken.None);

        var a1 = Assert.Single(primeiro, l => l.Eixo == "PerfilA");
        Assert.Equal("NaoAplicavel", a1.Status);
        Assert.StartsWith("login falhou", a1.NaoAplicavelMotivo);
        Assert.Equal("Passou", Assert.Single(primeiro, l => l.Eixo == "PerfilB").Status);   // módulo continuou
        Assert.Equal("Passou", Assert.Single(segundo, l => l.Eixo == "PerfilA").Status);    // próximo controle tenta de novo
    }

    [Fact]
    public async Task Sessao_e_preguicosa_e_cacheada_por_eixo()
    {
        var (ctx, login) = NovoContexto(NivelAgressividade.Completo);

        Assert.Same(SessaoAlvo.Anonima, await ctx.SessaoAsync(ContextoSessao.Anonimo, CancellationToken.None));
        Assert.Empty(login.Chamadas);
        var a1 = await ctx.SessaoAsync(ContextoSessao.PerfilA, CancellationToken.None);
        var a2 = await ctx.SessaoAsync(ContextoSessao.PerfilA, CancellationToken.None);
        Assert.Same(a1, a2);
        Assert.Equal([1], login.Chamadas);
    }

    [Theory]
    [InlineData(NivelAgressividade.Passivo, true, new[] { ContextoSessao.Anonimo })]
    [InlineData(NivelAgressividade.Seguro, true, new[] { ContextoSessao.Anonimo, ContextoSessao.PerfilA })]
    [InlineData(NivelAgressividade.Completo, true, new[] { ContextoSessao.Anonimo, ContextoSessao.PerfilA, ContextoSessao.PerfilB })]
    [InlineData(NivelAgressividade.Completo, false, new[] { ContextoSessao.Anonimo })]
    public void Eixos_por_nivel_e_credencial(NivelAgressividade aNivel, bool aTemCredencial, ContextoSessao[] aEsperado)
    {
        var (ctx, _) = NovoContexto(aNivel);
        Assert.Equal(aEsperado, ctx.Eixos(aTemCredencial));
    }

    [Theory]
    [InlineData("Passivo", NivelAgressividade.Passivo)]
    [InlineData("Seguro", NivelAgressividade.Seguro)]
    [InlineData("Completo", NivelAgressividade.Completo)]
    [InlineData("??", NivelAgressividade.Passivo)]
    public void Nivel_vem_do_PerfilVarredura(string aPerfil, NivelAgressividade aEsperado) =>
        Assert.Equal(aEsperado, NivelAgressividadeConversao.DoPerfil(aPerfil));

    [Fact]
    public async Task RadHttp_injeta_Bearer_ou_cookies_do_eixo()
    {
        using var site = SiteQueEcoaIdentidade();
        var http = new RadHttp(Options.Create(new HttpEgressOptions()), NullLogger<RadHttp>.Instance, new BaselineResposta());
        var escopo = new RegrasEscopo(["localhost"], true, 1024 * 1024, 3, false);
        var url = site.Base + "eu";

        async Task<string> Quem(ContextoSessao aEixo, SessaoAlvo aSessao)
        {
            var r = await http.EnviarAsync(url, escopo, () => new HttpRequestMessage(HttpMethod.Get, url), aEixo, aSessao, null, CancellationToken.None);
            Assert.Equal(aEixo, r.Eixo);
            return System.Text.Encoding.UTF8.GetString(r.Corpo);
        }

        Assert.Equal("anonimo", await Quem(ContextoSessao.Anonimo, SessaoAlvo.Anonima));
        Assert.Equal("Bearer abc", await Quem(ContextoSessao.PerfilA, new SessaoAlvo("abc", new Dictionary<string, string>())));
        Assert.Equal("cookie:a=1; b=2", await Quem(ContextoSessao.PerfilB,
            new SessaoAlvo(null, new Dictionary<string, string> { ["a"] = "1", ["b"] = "2" })));
    }

    [Fact]
    public void Converte_sessao_antiga_em_token_ou_cookies()
    {
        var bearer = SessaoHttp.Converter(new Api.Services.SessaoAlvo("Authorization", "Bearer xyz", "/login"));
        Assert.Equal("xyz", bearer.Token);
        Assert.Empty(bearer.Cookies);

        var cookie = SessaoHttp.Converter(new Api.Services.SessaoAlvo("Cookie", "sid=1; xsrf=2", "/login"));
        Assert.Null(cookie.Token);
        Assert.Equal("1", cookie.Cookies["sid"]);
        Assert.Equal("2", cookie.Cookies["xsrf"]);
    }

    // ── Aceite ───────────────────────────────────────────────

    [Fact]
    public async Task Aceite_checagem_de_headers_no_lab_produz_tres_resultados_separados()
    {
        using var site = SiteQueEcoaIdentidade();
        var (ctx, _) = NovoContexto(NivelAgressividade.Completo);

        var linhas = await ChecagemPorEixo.ExecutarAsync(new XContentTypeOptionsCheck(), AlvoDo(site), 7, ctx, true,
            ChecagemPorEixo.ClienteDoEixo, CancellationToken.None);

        Assert.Equal(3, linhas.Count);
        Assert.Equal(3, linhas.Select(l => l.Eixo).Distinct().Count());
        Assert.All(linhas, l => { Assert.Equal("HTTP-04", l.ControleCodigo); Assert.Equal("Passou", l.Status); });
    }

    [Fact]
    public async Task Aceite_autenticacao_distingue_anonimo_de_autenticado()
    {
        using var site = SiteQueEcoaIdentidade();
        var (ctx, _) = NovoContexto(NivelAgressividade.Seguro);

        var linhas = await ChecagemPorEixo.ExecutarAsync(new ControleQuemSouEu(), AlvoDo(site), 7, ctx, true,
            ChecagemPorEixo.ClienteDoEixo, CancellationToken.None);

        Assert.Equal("Falhou", Assert.Single(linhas, l => l.Eixo == "Anonimo").Status);
        Assert.Equal("Passou", Assert.Single(linhas, l => l.Eixo == "PerfilA").Status);
        Assert.Equal("NaoAplicavel", Assert.Single(linhas, l => l.Eixo == "PerfilB").Status);
    }
}
