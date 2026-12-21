using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Workers;
using SessaoAlvo = RadTestSecurity.Api.Models.SessaoAlvo;

namespace RadTestSecurity.Tests.Fidelidade;

/// <summary>Bloco A — baseline de resposta e soft-404.</summary>
public class BlocoABaselineTests
{
    private const int AlvoId = 7;
    private static readonly RegrasEscopo EscopoLocal = new(["localhost"], true, 1024 * 1024, 3, false);

    private static RadHttp NovoRadHttp(BaselineResposta aBaseline) =>
        new(Options.Create(new HttpEgressOptions()), NullLogger<RadHttp>.Instance, aBaseline);

    private static async Task<RespostaRadHttp> GetAsync(RadHttp aHttp, string aUrl, int? aAlvoId = AlvoId) =>
        await aHttp.EnviarAsync(aUrl, EscopoLocal, () => new HttpRequestMessage(HttpMethod.Get, aUrl),
            ContextoSessao.Anonimo, SessaoAlvo.Anonima, null,
            CancellationToken.None, aAlvoId);

    private static string Texto(RespostaRadHttp r) => System.Text.Encoding.UTF8.GetString(r.Corpo);

    private static async Task RegistrarBaselineAsync(RadHttp aHttp, string aBase, int aSeed = 0x1234)
    {
        var r = await GetAsync(aHttp, aBase + aHttp.Baseline.CaminhoSonda(aSeed).TrimStart('/'), null);
        aHttp.Baseline.Registrar(AlvoId, (int)r.Status, Texto(r), r.ContentType);
    }

    [Fact]
    public async Task Spa_que_devolve_o_mesmo_html_classifica_env_como_Soft404()
    {
        using var spa = SiteFalso.Spa();
        var http = NovoRadHttp(new BaselineResposta());
        await RegistrarBaselineAsync(http, spa.Base);

        var env = await GetAsync(http, spa.Base + ".env");

        Assert.Equal(ClassificacaoResposta.Soft404, env.Classificacao);
        Assert.False(AssinaturaConteudo.EhEnv(Texto(env)));
    }

    [Fact]
    public async Task App_com_env_real_classifica_Real_e_EhEnv()
    {
        using var lab = new SiteFalso(req => req.Url!.AbsolutePath == "/.env"
            ? SiteFalso.Texto(200, "text/plain", "DB_HOST=sql01\nDB_USER=app\nJWT_KEY=***\n")
            : SiteFalso.Texto(200, "text/html", SiteFalso.IndexHtml()));
        var http = NovoRadHttp(new BaselineResposta());
        await RegistrarBaselineAsync(http, lab.Base);

        var env = await GetAsync(http, lab.Base + ".env");

        Assert.Equal(ClassificacaoResposta.Real, env.Classificacao);
        Assert.True(AssinaturaConteudo.EhEnv(Texto(env)));
        Assert.True(AssinaturaConteudo.Confere("env", env.Corpo, Texto(env)));
    }

    [Fact]
    public async Task Sem_baseline_registrado_classifica_SemBaseline()
    {
        using var spa = SiteFalso.Spa();
        var http = NovoRadHttp(new BaselineResposta());

        Assert.Equal(ClassificacaoResposta.SemBaseline, (await GetAsync(http, spa.Base + ".env")).Classificacao);
        Assert.Equal(ClassificacaoResposta.SemBaseline, (await GetAsync(http, spa.Base + ".env", null)).Classificacao);
    }

    [Fact]
    public void Normalizador_ignora_guid_e_data_diferentes()
    {
        var a = $"<p>pedido {Guid.NewGuid()} gerado em 2026-12-21T10:00:00.123Z nonce a1b2c3d4e5f6a7b8c9 ts 1734775200123</p>";
        var b = $"<p>pedido {Guid.NewGuid()}   gerado em 2025-01-02T23:59:59Z nonce ffeeddccbbaa99887766 ts 1700000000999</p>";

        Assert.Equal(NormalizadorCorpo.Hash(a), NormalizadorCorpo.Hash(b));
        Assert.NotEqual(NormalizadorCorpo.Hash(a), NormalizadorCorpo.Hash("<p>outra coisa</p>"));
        Assert.Equal(string.Empty, NormalizadorCorpo.Normalizar(""));
    }

    [Theory]
    [InlineData("zip", new byte[] { 0x50, 0x4B, 0x03, 0x04, 0x00 }, "", true)]
    [InlineData("zip", new byte[] { 0x3C, 0x21, 0x64, 0x6F }, "<!do", false)]
    [InlineData("sql", new byte[0], "CREATE TABLE Cliente (Id INT);", true)]
    [InlineData("sql", new byte[0], "<html>nada</html>", false)]
    [InlineData("env", new byte[0], "A_KEY=1\nB_KEY=2", true)]
    [InlineData("env", new byte[0], "A_KEY=1", false)]
    [InlineData("githead", new byte[0], "ref: refs/heads/main", true)]
    [InlineData("githead", new byte[0], "<!doctype html>", false)]
    [InlineData("desconhecido", new byte[0], "qualquer", true)]
    public void Assinatura_confere_por_tipo(string aTipo, byte[] aCorpo, string aTexto, bool aEsperado) =>
        Assert.Equal(aEsperado, AssinaturaConteudo.Confere(aTipo, aCorpo, aTexto));

    [Fact]
    public void BaselineResposta_caminho_sonda_e_deterministico()
    {
        var b = new BaselineResposta();
        Assert.Equal("/radtest-nao-existe-0000002a", b.CaminhoSonda(42));
        Assert.Equal(b.CaminhoSonda(42), new BaselineResposta().CaminhoSonda(42));
    }

    // ── Aceite: Arquivos com a fidelidade ligada ────────────────

    [Fact]
    public async Task Aceite_contra_spa_Arquivos_nao_reporta_env_git_nem_backup()
    {
        // SPA "traiçoeiro": devolve o mesmo corpo texto (com nonce) para tudo, com cara de .env.
        using var spa = new SiteFalso(_ => SiteFalso.Texto(200, "text/plain",
            $"APP_NAME=portal\nAPP_BUILD={Guid.NewGuid()}\n"));
        var achados = new List<AchadoArquivo>();

        await ArquivosWorker.VarrerSiteAsync(spa.Base, achados, CancellationToken.None, new BaselineResposta(), AlvoId, new SeedRun(99));

        Assert.DoesNotContain(achados, a => a.RegraCodigo is "SITE-ENV" or "SITE-GIT" or "SITE-BACKUP" or "SITE-DUMP");
    }

    [Fact]
    public async Task Aceite_contra_lab_Arquivos_continua_reportando()
    {
        using var lab = new SiteFalso(req => req.Url!.AbsolutePath switch
        {
            "/.env" => SiteFalso.Texto(200, "text/plain", "DB_HOST=sql01\nDB_USER=app\n"),
            "/.git/HEAD" => SiteFalso.Texto(200, "text/plain", "ref: refs/heads/main\n"),
            "/backup.zip" => (200, "application/zip", new byte[] { 0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00 }),
            _ => SiteFalso.Texto(200, "text/html", SiteFalso.IndexHtml()),
        });
        var achados = new List<AchadoArquivo>();
        var registrados = new List<string>();

        await ArquivosWorker.VarrerSiteAsync(lab.Base, achados, CancellationToken.None, new BaselineResposta(), AlvoId, new SeedRun(99),
            (caminho, _) => { registrados.Add(caminho); return Task.CompletedTask; });

        var regras = achados.Select(a => a.RegraCodigo).ToHashSet();
        Assert.Contains("SITE-ENV", regras);
        Assert.Contains("SITE-GIT", regras);
        Assert.Contains("SITE-BACKUP", regras);
        Assert.Equal(["/radtest-nao-existe-00000063"], registrados);
    }

    [Fact]
    public void Flag_Fidelidade_desligada_por_padrao_e_aceita_as_duas_chaves()
    {
        var vazia = new ConfigurationBuilder().Build();
        Assert.False(Api.Services.Fidelidade.Ligado(vazia, "Arquivos"));
        Assert.False(Api.Services.Fidelidade.Ligado(null, "Arquivos"));

        var direta = new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?> { ["Fidelidade:Arquivos"] = "true" }).Build();
        Assert.True(Api.Services.Fidelidade.Ligado(direta, "Arquivos"));

        var habilitado = new ConfigurationBuilder().AddInMemoryCollection(
            new Dictionary<string, string?> { ["Fidelidade:Habilitado:Arquivos"] = "true", ["Fidelidade:Habilitado:Checks"] = "false" }).Build();
        Assert.True(Api.Services.Fidelidade.Ligado(habilitado, "Arquivos"));
        Assert.False(Api.Services.Fidelidade.Ligado(habilitado, "Checks"));
    }
}
