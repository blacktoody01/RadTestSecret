using Microsoft.Extensions.Configuration;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Varredura;
using RadTestSecurity.Api.Workers;

namespace RadTestSecurity.Tests.Fidelidade;

/// <summary>Bloco D — controle negativo obrigatório (Prova + Controle + Baseline).</summary>
public class BlocoDControleNegativoTests
{
    /// <summary>Repositório em memória: só o que o RegistrarAsync usa.</summary>
    private sealed class AchadoRepoMemoria : IAchadoRepository
    {
        public List<Achado> Upserts { get; } = [];
        public Dictionary<int, string?> Situacoes { get; } = [];
        public List<(int AchadoId, string Conteudo, string Papel, int? RunId)> Evidencias { get; } = [];

        public Task<(int Id, string Status)> UpsertAsync(Achado aAchado)
        {
            Upserts.Add(aAchado);
            return Task.FromResult((Upserts.Count, "Aberto"));
        }

        public Task RegistrarEvidenciaPapelAsync(int aAchadoId, string aConteudo, string aPapel, int? aRunId)
        {
            Evidencias.Add((aAchadoId, aConteudo, aPapel, aRunId));
            return Task.CompletedTask;
        }

        public Task AtualizarSituacaoAsync(int aAchadoId, string? aSituacao)
        {
            Situacoes[aAchadoId] = aSituacao;
            return Task.CompletedTask;
        }

        public Task<Achado?> BuscarAsync(int aId) => throw new NotSupportedException();
        public Task<List<Achado>> ListarPorAlvoAsync(int aAlvoId, string? aStatus, string? aSeveridade, int aLimite = 500) => throw new NotSupportedException();
        public Task<Dictionary<string, int>> ContagemPorSeveridadeAsync(int aAlvoId) => throw new NotSupportedException();
        public Task<int> MarcarAusentesComoCorrigidosAsync(int aAlvoId, IReadOnlyCollection<string> aEtapas, int aRunId) => throw new NotSupportedException();
        public Task<bool> MudarStatusAsync(int aId, string aStatus, int aUsuarioId, string aMotivo) => throw new NotSupportedException();
        public Task<HashSet<string>> ChavesFalsosPositivosAsync(int aAlvoId) => throw new NotSupportedException();
        public Task<List<string>> EtapasComAchadoAbertoAsync(int aAlvoId) => throw new NotSupportedException();
        public Task RegistrarEvidenciaAsync(int aAchadoId, string aConteudoMascarado, int? aRunId) => throw new NotSupportedException();
        public Task<List<(string ConteudoMascarado, string Hash, string? HashAnterior, DateTime CriadoEm)>> HistoricoEvidenciaAsync(int aAchadoId) => throw new NotSupportedException();
    }

    private static IConfiguration Config(bool aAchados) => new ConfigurationBuilder()
        .AddInMemoryCollection(new Dictionary<string, string?> { ["Fidelidade:Habilitado:Achados"] = aAchados ? "true" : "false" })
        .Build();

    private static AchadoService Servico(AchadoRepoMemoria aRepo, bool aAchados) => new(aRepo, null!, null!, Config(aAchados));

    private static readonly EvidenciaPapel[] TresPapeis =
    [
        new(PapelEvidencia.Prova, "GET /api/pedidos/2 como A → 200 com dados de B"),
        new(PapelEvidencia.Controle, "GET /api/pedidos/1 como A → 200 (próprio) e /api/pedidos/999999 → 404"),
        new(PapelEvidencia.Baseline, "GET /radtest-nao-existe-0000002a → 404"),
    ];

    [Fact]
    public async Task Achado_sem_controle_fica_Suspeita_e_SemControle()
    {
        var repo = new AchadoRepoMemoria();
        var semControle = new AchadoEtapa("Validacao", "AcessoCruzado|GET /api/pedidos/{id}", "IDOR", "High",
            Evidencias: [TresPapeis[0], TresPapeis[2]]);

        await Servico(repo, true).RegistrarAsync(5, 77, [semControle]);

        var gravado = Assert.Single(repo.Upserts);
        Assert.Equal("Suspeita", gravado.Confianca);
        Assert.Equal("SemControle", gravado.Situacao);
        Assert.Equal("SemControle", repo.Situacoes[1]);
        Assert.Equal(2, repo.Evidencias.Count);
    }

    [Fact]
    public async Task Com_os_tres_papeis_fica_Confirmado_e_grava_cada_papel()
    {
        var repo = new AchadoRepoMemoria();
        var completo = new AchadoEtapa("Validacao", "AcessoCruzado|GET /api/pedidos/{id}", "IDOR", "High", Evidencias: TresPapeis);

        await Servico(repo, true).RegistrarAsync(5, 77, [completo]);

        var gravado = Assert.Single(repo.Upserts);
        Assert.Equal("Confirmado", gravado.Confianca);
        Assert.Null(gravado.Situacao);
        Assert.Equal(["Prova", "Controle", "Baseline"], repo.Evidencias.Select(e => e.Papel));
        Assert.All(repo.Evidencias, e => { Assert.Equal(1, e.AchadoId); Assert.Equal(77, e.RunId); });
    }

    [Fact]
    public async Task Achado_sem_evidencia_nenhuma_tambem_fica_Suspeita()
    {
        var repo = new AchadoRepoMemoria();
        // SqliLab é "Confirmado" pelo classificador antigo; com a regra D, sem evidência não é.
        await Servico(repo, true).RegistrarAsync(5, 77, [new AchadoEtapa("SqliLab", "UnionBased|GET /x", "SQLi", "Critical")]);

        Assert.Equal("Suspeita", repo.Upserts[0].Confianca);
        Assert.Equal("SemControle", repo.Upserts[0].Situacao);
    }

    [Fact]
    public async Task Sem_a_flag_a_gravacao_continua_como_antes()
    {
        var repo = new AchadoRepoMemoria();
        await Servico(repo, false).RegistrarAsync(5, 77, [new AchadoEtapa("SqliLab", "UnionBased|GET /x", "SQLi", "Critical")]);

        Assert.Equal("Confirmado", repo.Upserts[0].Confianca);   // classificador antigo
        Assert.Null(repo.Upserts[0].Situacao);
        Assert.Empty(repo.Situacoes);                            // nada de coluna nova sem a flag
        Assert.Empty(repo.Evidencias);
    }

    [Fact]
    public void Evidencia_vazia_nao_conta_como_papel()
    {
        var (conf, sit) = RegraEvidencia.Avaliar([TresPapeis[0], new(PapelEvidencia.Controle, "  "), TresPapeis[2]]);
        Assert.Equal("Suspeita", conf);
        Assert.Equal("SemControle", sit);
        Assert.Equal(("Confirmado", (string?)null), RegraEvidencia.Avaliar(TresPapeis));
    }

    [Fact]
    public void Veredito_usa_a_mesma_regra_de_evidencia_que_a_gravacao()
    {
        var achados = VarreduraWorker.ComConfianca([
            new AchadoEtapa("SqliLab", "UnionBased|GET /x", "SQLi", "Critical"),
            new AchadoEtapa("Validacao", "AcessoCruzado|GET /p", "IDOR", "High", Evidencias: TresPapeis),
        ], aExigirEvidencia: true);

        Assert.Equal(["Suspeita", "Confirmado"], achados.Select(a => a.Confianca));

        var r = VereditoService.Avaliar(new PoliticaVarredura(), [new ResultadoEtapa("SqliLab", "Concluido", "ok", [achados[0]])],
            [], new HashSet<string>(), DateTime.UtcNow, null, aSoConfirmadoReprova: true);
        Assert.Equal("Ressalvas", r.Veredito);
    }
}
