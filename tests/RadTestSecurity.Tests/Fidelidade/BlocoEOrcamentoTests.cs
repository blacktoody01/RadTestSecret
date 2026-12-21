using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using RadTestSecurity.Api.Checks;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Varredura;
using RadTestSecurity.Api.Workers;
using SessaoAlvo = RadTestSecurity.Api.Models.SessaoAlvo;

namespace RadTestSecurity.Tests.Fidelidade;

/// <summary>Bloco E — orçamento de requisições e determinismo.</summary>
public class BlocoEOrcamentoTests
{
    private static IConfiguration Config(int aTotal, params (string Modulo, int Saldo)[] aPorModulo)
    {
        var dados = new Dictionary<string, string?> { ["Fidelidade:OrcamentoTotal"] = aTotal.ToString() };
        foreach (var (modulo, saldo) in aPorModulo) dados[$"Fidelidade:OrcamentoPorModulo:{modulo}"] = saldo.ToString();
        return new ConfigurationBuilder().AddInMemoryCollection(dados).Build();
    }

    [Fact]
    public void Orcamento_do_modulo_estoura_com_mensagem_do_modulo()
    {
        var orc = new OrcamentoRun(Config(100, ("Checks", 2)));
        orc.Consumir("Checks");
        orc.Consumir("Checks");
        var ex = Assert.Throws<OrcamentoEsgotadoException>(() => orc.Consumir("Checks"));
        Assert.Contains("Checks", ex.Message);
        orc.Consumir("Arquivos");                       // outro módulo, sem teto próprio: só o total vale
        Assert.Equal(4, orc.Usado);
    }

    [Fact]
    public void Orcamento_total_vale_para_todos_os_modulos()
    {
        var orc = new OrcamentoRun(Config(2));
        orc.Consumir("Dast");
        orc.Consumir("Sqli");
        Assert.Throws<OrcamentoEsgotadoException>(() => orc.Consumir("Carga"));
    }

    [Fact]
    public void Orcamento_usa_os_padroes_da_especificacao()
    {
        var orc = new OrcamentoRun(new ConfigurationBuilder().Build());
        for (var i = 0; i < 3000; i++) orc.Consumir("Qualquer");
        Assert.Throws<OrcamentoEsgotadoException>(() => orc.Consumir("Qualquer"));
    }

    [Fact]
    public void Duas_SeedRun_com_a_mesma_seed_geram_a_mesma_sequencia()
    {
        var a = new SeedRun(1234);
        var b = new SeedRun(1234);
        var lista = new[] { "/a", "/b", "/c", "/d" };

        var seqA = Enumerable.Range(0, 50).Select(_ => a.Proximo(0, 1000)).Concat(Enumerable.Range(0, 10).Select(_ => a.Escolher(lista).Length)).ToList();
        var seqB = Enumerable.Range(0, 50).Select(_ => b.Proximo(0, 1000)).Concat(Enumerable.Range(0, 10).Select(_ => b.Escolher(lista).Length)).ToList();

        Assert.Equal(seqA, seqB);
        Assert.Equal(1234, a.Valor);
        Assert.NotEqual(seqA.Take(50), Enumerable.Range(0, 50).Select(_ => new SeedRun(4321).Proximo(0, 1000)));
    }

    [Fact]
    public void Jitter_do_retry_com_semente_e_reprodutivel()
    {
        var a = FalhaTransiente.Atraso(2, new SeedRun(7));
        var b = FalhaTransiente.Atraso(2, new SeedRun(7));
        Assert.Equal(a, b);
        Assert.InRange(a.TotalMilliseconds, 1000, 1249);
        Assert.InRange(FalhaTransiente.Atraso(1).TotalMilliseconds, 500, 749);
    }

    // ── E.3: encerramento por orçamento ──────────────────────

    private sealed class LoginNenhum : ILoginAlvoPerfis
    {
        public Task<SessaoAlvo?> EntrarAsync(int aAlvoId, int aPerfil, CancellationToken aCt) => Task.FromResult<SessaoAlvo?>(null);
    }

    [Fact]
    public async Task Estourar_orcamento_do_modulo_termina_Incompleto_com_motivo()
    {
        using var site = new SiteFalso(_ => SiteFalso.Texto(200, "text/plain", "ok"),
            _ => new Dictionary<string, string> { ["X-Content-Type-Options"] = "nosniff" });
        var alvo = new Alvo { Id = 1, Nome = "lab", UrlBase = site.Base.TrimEnd('/'), HealthPath = "/health" };
        var ctx = new ContextoExecucao(1, 1, NivelAgressividade.Passivo,
            new ServiceCollection().AddSingleton<ILoginAlvoPerfis>(new LoginNenhum()).BuildServiceProvider());
        var regras = Enumerable.Range(0, 5).Select(_ => (ICheckRule)new XContentTypeOptionsCheck()).ToList();
        var gravadas = new List<ResultadoControle>();

        var r = await ChecagemPorEixo.ExecutarTodasAsync(regras, alvo, 9, ctx, false,
            new OrcamentoRun(Config(100, ("Checks", 2))), l => { gravadas.Add(l); return Task.CompletedTask; }, null, CancellationToken.None);

        Assert.Equal("Incompleto", r.Status);
        Assert.Contains("Checks", r.Motivo);
        Assert.Equal(2, site.Requisicoes);                                   // parou no teto, não foi além
        var incompleto = Assert.Single(gravadas, g => g.Status == "Incompleto");
        Assert.Equal("ORCAMENTO", incompleto.ControleCodigo);
        Assert.Contains("Checks", incompleto.Detalhe);
    }

    [Fact]
    public async Task Sem_estourar_a_checagem_termina_Concluido()
    {
        using var site = new SiteFalso(_ => SiteFalso.Texto(200, "text/plain", "ok"));
        var alvo = new Alvo { Id = 1, Nome = "lab", UrlBase = site.Base.TrimEnd('/'), HealthPath = "/health" };
        var ctx = new ContextoExecucao(1, 1, NivelAgressividade.Passivo,
            new ServiceCollection().AddSingleton<ILoginAlvoPerfis>(new LoginNenhum()).BuildServiceProvider());

        var r = await ChecagemPorEixo.ExecutarTodasAsync([new XContentTypeOptionsCheck()], alvo, 9, ctx, false,
            new OrcamentoRun(Config(100, ("Checks", 50))), _ => Task.CompletedTask, null, CancellationToken.None);

        Assert.Equal("Concluido", r.Status);
        Assert.Equal(1, r.Falhou);
    }

    [Fact]
    public async Task Arquivos_com_orcamento_curto_sobe_OrcamentoEsgotado()
    {
        using var spa = SiteFalso.Spa();
        var achados = new List<AchadoArquivo>();

        await Assert.ThrowsAsync<OrcamentoEsgotadoException>(() => ArquivosWorker.VarrerSiteAsync(spa.Base, achados,
            CancellationToken.None, new BaselineResposta(), 1, new SeedRun(5), null, new OrcamentoRun(Config(1000, ("Arquivos", 10)))));
        Assert.Equal(10, spa.Requisicoes);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void Orcamento_estourado_nunca_resulta_em_Aprovado(bool aEtapaFalhaBloqueia)
    {
        Assert.Equal("Incompleto", VarreduraWorker.StatusEtapa("Incompleto"));
        Assert.Equal("Concluido", VarreduraWorker.StatusEtapa("Concluido"));
        Assert.Equal("Erro", VarreduraWorker.StatusEtapa(null));

        var etapa = new ResultadoEtapa("Checkagem", VarreduraWorker.StatusEtapa("Incompleto"),
            "Incompleto: Orçamento de requisições esgotado no módulo Checks.", []);
        var r = VereditoService.Avaliar(new PoliticaVarredura { EtapaFalhaBloqueia = aEtapaFalhaBloqueia }, [etapa], [],
            new HashSet<string>(), DateTime.UtcNow, null, aSoConfirmadoReprova: true);

        Assert.NotEqual("Aprovado", r.Veredito);
        Assert.Contains(r.Motivos, m => m.Titulo.Contains("Incompleto"));
    }

    // ── Aceite ───────────────────────────────────────────────

    private static async Task<List<string>> CaminhosDeUmRunAsync(int aSeed)
    {
        using var spa = SiteFalso.Spa();
        await ArquivosWorker.VarrerSiteAsync(spa.Base, [], CancellationToken.None, new BaselineResposta(), 1, new SeedRun(aSeed));
        lock (spa.Caminhos) return [.. spa.Caminhos];
    }

    [Fact]
    public async Task Aceite_dois_runs_com_a_mesma_seed_percorrem_as_mesmas_rotas_na_mesma_ordem()
    {
        var run1 = await CaminhosDeUmRunAsync(2026);
        var run2 = await CaminhosDeUmRunAsync(2026);
        var outro = await CaminhosDeUmRunAsync(2027);

        Assert.True(run1.Count > 40);
        Assert.Equal(run1, run2);
        Assert.NotEqual(run1, outro);   // a semente muda os caminhos sondados de baseline
    }
}
