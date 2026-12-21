using System.Text;
using System.Transactions;
using Microsoft.Extensions.Configuration;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Repositories;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Varredura;
using RadTestSecurity.Api.Workers;

namespace RadTestSecurity.Tests.Fidelidade;

/// <summary>
/// Fidelidade D.3 — módulo Arquivos com três evidências (Baseline, Controle, Prova) por achado,
/// regras de decisão (Soft404 → NaoAplicavel; assinatura; content-type do fallback; confirmação dupla)
/// e gravação transacional.
/// </summary>
public class BlocoD3ArquivosTests
{
    private const int AlvoId = 31;
    private static readonly string SegredoFake = "Liv" + "eKey-7a6b5c4d3e2f";

    // ─── Varredura do site (regras 1–4) ───────────────────────────────────

    [Fact]
    public async Task Spa_que_devolve_index_para_tudo_nao_gera_achado_so_NaoAplicavel()
    {
        using var spa = SiteFalso.Spa();
        var achados = await VarrerAsync(spa.Base);

        Assert.DoesNotContain(achados, a => a.Severidade != "Info");
        Assert.DoesNotContain(achados, a => a.RegraCodigo is "SITE-ENV" or "SITE-GIT" or "SITE-BACKUP" or "SITE-DUMP");
        var linha = Assert.Single(achados, a => a.RegraCodigo == DecisaoArquivos.RegraNaoAplicavel);
        Assert.StartsWith("NaoAplicavel:", linha.Titulo);
        Assert.Contains("/.env", linha.Evidencia);
        Assert.Empty(Normalizador.DeArquivos(new RunArquivos { Achados = achados }));
    }

    [Fact]
    public async Task Spa_com_env_real_fica_Confirmado_com_tres_evidencias_distintas()
    {
        using var site = new SiteFalso(r => r.Url!.AbsolutePath == "/.env"
            ? SiteFalso.Texto(200, "text/plain", "DB_HOST=sql01\nDB_PASS" + "WORD=" + SegredoFake + "\n")
            : SiteFalso.Texto(200, "text/html", SiteFalso.IndexHtml()));

        var achados = await VarrerAsync(site.Base);

        var env = Assert.Single(achados, a => a.RegraCodigo == "SITE-ENV");
        Assert.Equal(RegraEvidencia.Confirmado, env.Confianca);
        Assert.Null(env.MotivoConfianca);
        Assert.False(string.IsNullOrWhiteSpace(env.EvidenciaBaseline));
        Assert.False(string.IsNullOrWhiteSpace(env.EvidenciaControle));
        Assert.False(string.IsNullOrWhiteSpace(env.EvidenciaProva));
        Assert.NotEqual(env.EvidenciaBaseline, env.EvidenciaControle);
        Assert.Contains("radtest-nao-existe-", env.EvidenciaControle);
        Assert.Contains("caminho inexistente do run", env.EvidenciaControle);
        Assert.Contains("rts-", env.EvidenciaBaseline);
        Assert.Contains("User-Agent: RadTestSecurity-ArquivosSensiveis/1.0", env.EvidenciaProva);
        Assert.Contains("DB_HOST", env.EvidenciaProva);           // primeiros bytes do corpo
        Assert.DoesNotContain(SegredoFake, env.EvidenciaProva);   // ...mascarados

        // Só o /.env: os outros .env.* caem no index.html (NaoAplicavel)
        Assert.Contains(achados, a => a.RegraCodigo == DecisaoArquivos.RegraNaoAplicavel);
        Assert.DoesNotContain(achados, a => a.RegraCodigo is "SITE-GIT" or "SITE-BACKUP" or "SITE-DUMP");
    }

    [Fact]
    public async Task Env_que_devolve_html_com_A_igual_B_fica_Suspeita_por_assinatura()
    {
        using var site = new SiteFalso(r => r.Url!.AbsolutePath == "/.env"
            ? SiteFalso.Texto(200, "text/html", "<html><body><p>A=B</p><p>config de exemplo</p></body></html>")
            : SiteFalso.Texto(200, "text/html", SiteFalso.IndexHtml()));

        var achados = await VarrerAsync(site.Base);

        var env = Assert.Single(achados, a => a.RegraCodigo == "SITE-ENV");
        Assert.Equal(RegraEvidencia.Suspeita, env.Confianca);
        Assert.Equal("assinatura de conteúdo não confere", env.MotivoConfianca);
        Assert.Contains("(suspeita: assinatura de conteúdo não confere)", env.Titulo);
        Assert.NotNull(env.EvidenciaProva);
    }

    [Fact]
    public async Task Zip_que_responde_html_fica_Suspeita_e_EhZip_falso()
    {
        const string html = "<html><body>Baixe aqui o backup</body></html>";
        using var site = new SiteFalso(r => r.Url!.AbsolutePath == "/backup.zip"
            ? SiteFalso.Texto(200, "text/html", html)
            : SiteFalso.Texto(200, "text/html", SiteFalso.IndexHtml()));

        var achados = await VarrerAsync(site.Base);

        Assert.False(AssinaturaConteudo.EhZip(Encoding.UTF8.GetBytes(html)));
        var zip = Assert.Single(achados, a => a.RegraCodigo == "SITE-BACKUP");
        Assert.Equal(RegraEvidencia.Suspeita, zip.Confianca);
        Assert.Equal(DecisaoArquivos.MotivoAssinatura, zip.MotivoConfianca);
    }

    [Fact]
    public async Task Mesmo_content_type_do_fallback_fica_Suspeita()
    {
        // .env com conteúdo de .env, mas servido como text/html — o mesmo tipo do index.html do SPA.
        using var site = new SiteFalso(r => r.Url!.AbsolutePath == "/.env"
            ? SiteFalso.Texto(200, "text/html", "DB_HOST=sql01\nDB_USER=app\n")
            : SiteFalso.Texto(200, "text/html", SiteFalso.IndexHtml()));

        var achados = await VarrerAsync(site.Base);

        var env = Assert.Single(achados, a => a.RegraCodigo == "SITE-ENV");
        Assert.Equal(RegraEvidencia.Suspeita, env.Confianca);
        Assert.Equal(DecisaoArquivos.MotivoMesmoTipo, env.MotivoConfianca);
    }

    [Fact]
    public async Task Arquivo_que_nao_reproduz_fica_Suspeita()
    {
        var vezes = 0;
        using var site = new SiteFalso(r =>
        {
            if (r.Url!.AbsolutePath != "/.env") return SiteFalso.Texto(404, "text/html", "<h1>404</h1>");
            var n = Interlocked.Increment(ref vezes);
            return SiteFalso.Texto(200, "text/plain", $"DB_HOST=sql0{n}\nDB_USER=app{n}\n");
        });

        var achados = await VarrerAsync(site.Base);

        var env = Assert.Single(achados, a => a.RegraCodigo == "SITE-ENV");
        Assert.Equal(RegraEvidencia.Suspeita, env.Confianca);
        Assert.Equal(DecisaoArquivos.MotivoNaoReproduziu, env.MotivoConfianca);
    }

    [Fact]
    public async Task Lab_com_arquivos_plantados_continua_reportando_agora_Confirmado()
    {
        var zip = new byte[] { 0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x08, 0x00 };
        var plantados = new Dictionary<string, (string Tipo, byte[] Corpo)>
        {
            ["/.env"] = ("text/plain", Encoding.UTF8.GetBytes("DB_HOST=sql01\nDB_PASS" + "WORD=" + SegredoFake + "\n")),
            ["/.git/HEAD"] = ("text/plain", Encoding.UTF8.GetBytes("ref: refs/heads/main\n")),
            ["/backup.zip"] = ("application/zip", zip),
            ["/dump.sql"] = ("application/sql", Encoding.UTF8.GetBytes("CREATE TABLE Cliente (Id INT);\nINSERT INTO Cliente VALUES (1);\n")),
        };
        using var lab = new SiteFalso(r => plantados.TryGetValue(r.Url!.AbsolutePath, out var p)
            ? (200, p.Tipo, p.Corpo)
            : SiteFalso.Texto(404, "text/html", "<html><body>404 - não encontrado</body></html>"));

        var achados = await VarrerAsync(lab.Base);

        foreach (var regra in new[] { "SITE-ENV", "SITE-GIT", "SITE-BACKUP", "SITE-DUMP" })
        {
            var achado = Assert.Single(achados, a => a.RegraCodigo == regra && a.Local.EndsWith(
                regra switch { "SITE-ENV" => "/.env", "SITE-GIT" => "/.git/HEAD", "SITE-BACKUP" => "/backup.zip", _ => "/dump.sql" }));
            Assert.Equal(RegraEvidencia.Confirmado, achado.Confianca);
        }
        Assert.DoesNotContain(achados, a => a.RegraCodigo == DecisaoArquivos.RegraNaoAplicavel);
        Assert.All(achados, a => Assert.DoesNotContain(SegredoFake, (a.Evidencia ?? "") + a.EvidenciaProva));
    }

    [Fact]
    public void Assinatura_de_zip_le_so_os_4_primeiros_bytes()
    {
        var corpo = new byte[] { 0x50, 0x4B, 0x03, 0x04 }.Concat(Encoding.UTF8.GetBytes("<html>resto qualquer</html>")).ToArray();
        var d = DecisaoArquivos.Decidir(ClassificacaoResposta.Real, "zip", corpo, "", "application/zip", 404, "text/html");
        Assert.Equal(DecisaoArquivos.Destino.Confirmar, d.Destino);

        var curto = DecisaoArquivos.Decidir(ClassificacaoResposta.Real, "zip", [0x50, 0x4B, 0x03], "", "application/zip", 404, "text/html");
        Assert.Equal(DecisaoArquivos.Destino.Suspeita, curto.Destino);
        Assert.Equal(4 * 1024 * 1024, DecisaoArquivos.MaxBytesSonda);
    }

    [Fact]
    public void ControleNegativoArquivos_monta_o_par_como_na_especificacao()
    {
        var c = new ControleNegativoArquivos().Montar("/radtest-nao-existe-0000002a", 200, "abc", null);
        Assert.Equal("GET /radtest-nao-existe-0000002a", c.Requisicao);
        Assert.Equal("status=200 hash=abc content-type=-", c.Resposta);
        Assert.Equal("caminho inexistente do run", c.Motivo);
    }

    // ─── Gravação (AchadoService) ─────────────────────────────────────────

    [Fact]
    public async Task Achado_D3_chega_ao_AchadoService_com_tres_evidencias_e_papeis()
    {
        using var site = new SiteFalso(r => r.Url!.AbsolutePath == "/.env"
            ? SiteFalso.Texto(200, "text/plain", "DB_HOST=sql01\nDB_PASS" + "WORD=" + SegredoFake + "\n")
            : SiteFalso.Texto(200, "text/html", SiteFalso.IndexHtml()));
        var etapa = Normalizador.DeArquivos(new RunArquivos { Achados = await VarrerAsync(site.Base) });
        var repo = new AchadoRepoTransacional();

        await Servico(repo, aArquivos: true).RegistrarAsync(AlvoId, 900, etapa);

        var linha = Assert.Single(repo.Linhas.Values);
        Assert.Equal(RegraEvidencia.Confirmado, linha.Confianca);
        Assert.Equal(900, linha.UltimoRunId);
        Assert.Equal(new[] { PapelEvidencia.Baseline, PapelEvidencia.Controle, PapelEvidencia.Prova },
            repo.Evidencias.Select(e => e.Papel).ToArray());
        Assert.All(repo.Evidencias, e => Assert.DoesNotContain(SegredoFake, e.Conteudo));
        Assert.Null(repo.Situacoes[linha.Id]);
    }

    [Fact]
    public async Task Suspeita_grava_tres_evidencias_e_marca_SemControle()
    {
        var repo = new AchadoRepoTransacional();
        var id = await Servico(repo, true).RegistrarComEvidenciasAsync(Novo(RegraEvidencia.Suspeita),
            "GET /rts-1.txt → 200", "GET /radtest-nao-existe-1 → 200", "GET /.env → 200", CancellationToken.None);

        Assert.Equal(RegraEvidencia.Suspeita, repo.Linhas.Values.Single().Confianca);
        Assert.Equal(RegraEvidencia.SemControle, repo.Situacoes[id]);
        Assert.Equal(3, repo.Evidencias.Count);
    }

    [Fact]
    public async Task O_mesmo_achado_duas_vezes_fica_uma_linha_com_Ocorrencias_2()
    {
        var repo = new AchadoRepoTransacional();
        var servico = Servico(repo, true);

        var id1 = await servico.RegistrarComEvidenciasAsync(Novo(RegraEvidencia.Confirmado), "b", "c", "p", CancellationToken.None);
        var id2 = await servico.RegistrarComEvidenciasAsync(Novo(RegraEvidencia.Confirmado), "b", "c", "p", CancellationToken.None);

        Assert.Equal(id1, id2);
        var linha = Assert.Single(repo.Linhas.Values);
        Assert.Equal(2, linha.Ocorrencias);
        Assert.Equal(6, repo.Evidencias.Count);
    }

    [Fact]
    public async Task Falha_forcada_na_terceira_evidencia_nao_grava_achado_nenhum()
    {
        var repo = new AchadoRepoTransacional { FalharNaEvidencia = 3 };

        await Assert.ThrowsAsync<InvalidOperationException>(() => Servico(repo, true).RegistrarComEvidenciasAsync(
            Novo(RegraEvidencia.Confirmado), "b", "c", "p", CancellationToken.None));

        Assert.Empty(repo.Linhas);
        Assert.Empty(repo.Evidencias);
        Assert.Empty(repo.Situacoes);
    }

    [Fact]
    public async Task Com_a_flag_desligada_o_achado_de_Arquivos_segue_o_caminho_antigo()
    {
        var repo = new AchadoRepoTransacional();
        var etapa = new AchadoEtapa("Arquivos", "SITE-ENV|http://x/.env", ".env", "Critical",
            Evidencias: DecisaoArquivos.Evidencias("b", "c", "p"));

        await Servico(repo, aArquivos: false).RegistrarAsync(AlvoId, 1, [etapa]);

        Assert.Single(repo.Linhas);
        Assert.Empty(repo.Evidencias); // sem D.3 (e sem Achados), nenhuma evidência com papel é gravada
    }

    [Fact]
    public void Veredito_respeita_a_Suspeita_decidida_no_modulo_mesmo_com_tres_evidencias()
    {
        var etapa = new AchadoEtapa("Arquivos", "SITE-ENV|http://x/.env", ".env", "Critical",
            Confianca: RegraEvidencia.Suspeita, Evidencias: DecisaoArquivos.Evidencias("b", "c", "p"));

        var comEvidencia = VarreduraWorker.ComConfianca([etapa], aExigirEvidencia: true);

        Assert.Equal(RegraEvidencia.Suspeita, Assert.Single(comEvidencia).Confianca);
    }

    // ─── Apoio ────────────────────────────────────────────────────────────

    private static async Task<List<AchadoArquivo>> VarrerAsync(string aBase)
    {
        var achados = new List<AchadoArquivo>();
        await ArquivosWorker.VarrerSiteAsync(aBase, achados, CancellationToken.None, new BaselineResposta(), AlvoId, new SeedRun(42));
        return achados;
    }

    private static AchadoNovo Novo(string aConfianca) =>
        new(AlvoId, 7, "Arquivos", "SITE-ENV|http://alvo/.env", "Arquivo /.env acessível pelo navegador", "Critical", aConfianca);

    private static AchadoService Servico(AchadoRepoTransacional aRepo, bool aArquivos) =>
        new(aRepo, null!, null!, new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Fidelidade:Habilitado:Arquivos"] = aArquivos ? "true" : "false" })
            .Build());

    /// <summary>
    /// Repositório em memória que participa da transação ambiente (TransactionScope): sem Complete,
    /// tudo o que foi escrito nela volta ao estado anterior. Upsert com a semântica do MERGE (Ocorrencias + 1).
    /// </summary>
    private sealed class AchadoRepoTransacional : IAchadoRepository, IEnlistmentNotification
    {
        public Dictionary<(int, string, string), Achado> Linhas { get; private set; } = [];
        public List<(int AchadoId, string Conteudo, string Papel)> Evidencias { get; private set; } = [];
        public Dictionary<int, string?> Situacoes { get; private set; } = [];
        public int FalharNaEvidencia { get; init; }

        private int _proximoId = 1;
        private int _evidenciasTentadas;
        private Transaction? _alistada;
        private (Dictionary<(int, string, string), Achado>, List<(int, string, string)>, Dictionary<int, string?>, int)? _foto;

        private void Alistar()
        {
            var atual = Transaction.Current;
            if (atual == null || ReferenceEquals(atual, _alistada)) return;
            _foto = (Linhas.ToDictionary(k => k.Key, v => Clonar(v.Value)), [.. Evidencias], new(Situacoes), _proximoId);
            _alistada = atual;
            atual.EnlistVolatile(this, EnlistmentOptions.None);
        }

        private static Achado Clonar(Achado a) => new()
        {
            Id = a.Id, AlvoId = a.AlvoId, Etapa = a.Etapa, Chave = a.Chave, Titulo = a.Titulo, Severidade = a.Severidade,
            Confianca = a.Confianca, Ocorrencias = a.Ocorrencias, UltimoRunId = a.UltimoRunId, Situacao = a.Situacao,
        };

        public Task<(int Id, string Status)> UpsertAsync(Achado aAchado)
        {
            Alistar();
            var chave = (aAchado.AlvoId, aAchado.Etapa, aAchado.Chave);
            if (Linhas.TryGetValue(chave, out var existente))
            {
                existente.Ocorrencias++;
                existente.Confianca = aAchado.Confianca;
                existente.UltimoRunId = aAchado.UltimoRunId;
                return Task.FromResult((existente.Id, "Aberto"));
            }
            var nova = Clonar(aAchado);
            nova.Id = _proximoId++;
            nova.Ocorrencias = 1;
            Linhas[chave] = nova;
            return Task.FromResult((nova.Id, "Aberto"));
        }

        public Task RegistrarEvidenciaPapelAsync(int aAchadoId, string aConteudo, string aPapel, int? aRunId)
        {
            Alistar();
            if (++_evidenciasTentadas == FalharNaEvidencia)
                throw new InvalidOperationException("falha forçada no INSERT da evidência");
            Evidencias.Add((aAchadoId, aConteudo, aPapel));
            return Task.CompletedTask;
        }

        public Task AtualizarSituacaoAsync(int aAchadoId, string? aSituacao)
        {
            Alistar();
            Situacoes[aAchadoId] = aSituacao;
            return Task.CompletedTask;
        }

        public void Prepare(PreparingEnlistment aPreparo) => aPreparo.Prepared();
        public void Commit(Enlistment aEnlistment) { _foto = null; _alistada = null; aEnlistment.Done(); }
        public void InDoubt(Enlistment aEnlistment) => aEnlistment.Done();
        public void Rollback(Enlistment aEnlistment)
        {
            if (_foto is var (linhas, evidencias, situacoes, proximo))
            {
                Linhas = linhas; Evidencias = evidencias; Situacoes = situacoes; _proximoId = proximo;
            }
            _foto = null; _alistada = null;
            aEnlistment.Done();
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
}
