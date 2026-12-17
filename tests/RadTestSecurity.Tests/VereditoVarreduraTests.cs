using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Varredura;

namespace RadTestSecurity.Tests;

public class VereditoVarreduraTests
{
    private static readonly DateTime Agora = new(2026, 12, 9, 12, 0, 0, DateTimeKind.Utc);
    private static readonly HashSet<string> SemHistorico = [];

    private static ResultadoEtapa Etapa(string aTipo, params AchadoEtapa[] aAchados) =>
        new(aTipo, "Concluido", "ok", aAchados.ToList());

    private static ResultadoVeredito Avaliar(PoliticaVarredura? aPolitica, IReadOnlyList<ExcecaoAchado>? aExcecoes, params ResultadoEtapa[] aEtapas) =>
        VereditoService.Avaliar(aPolitica ?? new PoliticaVarredura(), aEtapas, aExcecoes ?? [], SemHistorico, Agora);

    [Fact]
    public void Sem_achados_e_aprovado()
    {
        var r = Avaliar(null, null, Etapa("Arquivos"), Etapa("Checkagem"));
        Assert.Equal("Aprovado", r.Veredito);
        Assert.Empty(r.Motivos);
    }

    [Fact]
    public void Critico_reprova_e_medio_vira_ressalva()
    {
        var r = Avaliar(null, null,
            Etapa("Arquivos", new AchadoEtapa("Arquivos", "NOM-ENV|.env", ".env", "Critical")),
            Etapa("Checkagem", new AchadoEtapa("Checkagem", "HTTP-07", "CSP", "Medium")));
        Assert.Equal("Reprovado", r.Veredito);
        Assert.Equal(1, r.Bloqueios);
        Assert.Equal(1, r.Ressalvas);
    }

    [Fact]
    public void Baixo_e_info_nao_entram()
    {
        var r = Avaliar(null, null, Etapa("Checkagem", new AchadoEtapa("Checkagem", "HTTP-06", "Referrer", "Low")));
        Assert.Equal("Aprovado", r.Veredito);
    }

    [Fact]
    public void Alto_respeita_a_politica()
    {
        var alto = Etapa("Validacao", new AchadoEtapa("Validacao", "LeituraSemAuth|GET /api/x", "Leu sem login", "High"));
        Assert.Equal("Reprovado", Avaliar(new PoliticaVarredura { AltoBloqueia = true }, null, alto).Veredito);
        Assert.Equal("Ressalvas", Avaliar(new PoliticaVarredura { AltoBloqueia = false }, null, alto).Veredito);
    }

    [Fact]
    public void Dast_high_ate_o_limite_e_ressalva_acima_reprova()
    {
        AchadoEtapa High(int i) => new("Dast", $"XSS|/p{i}", $"XSS {i}", "High");
        var politica = new PoliticaVarredura { MaxDastHigh = 2 };

        Assert.Equal("Ressalvas", Avaliar(politica, null, Etapa("Dast", High(1), High(2))).Veredito);
        Assert.Equal("Reprovado", Avaliar(politica, null, Etapa("Dast", High(1), High(2), High(3))).Veredito);
    }

    [Fact]
    public void Excecao_vigente_aceita_o_achado_e_vencida_nao()
    {
        var etapa = Etapa("Arquivos", new AchadoEtapa("Arquivos", "COD-CODIGOSENHA|src/Teste.cs", "Senha no código", "Critical"));
        ExcecaoAchado Excecao(DateTime? ate) => new()
        {
            AlvoId = 1, Etapa = "Arquivos", Chave = "COD-CODIGOSENHA|src/Teste.cs",
            Justificativa = "Senha de teste do payload", ValidaAte = ate, Ativa = true,
        };

        var vigente = Avaliar(null, [Excecao(Agora.AddDays(30))], etapa);
        Assert.Equal("Aprovado", vigente.Veredito);
        Assert.Equal("Aceito", Assert.Single(vigente.Motivos).Nivel);

        Assert.Equal("Reprovado", Avaliar(null, [Excecao(Agora.AddDays(-1))], etapa).Veredito);
    }

    [Fact]
    public void Etapa_que_nao_rodou_e_ressalva_ou_bloqueio_conforme_politica()
    {
        var pulada = new ResultadoEtapa("Dast", "Pulada", "ZAP não instalado", []);
        Assert.Equal("Ressalvas", Avaliar(new PoliticaVarredura { EtapaFalhaBloqueia = false }, null, pulada).Veredito);
        Assert.Equal("Reprovado", Avaliar(new PoliticaVarredura { EtapaFalhaBloqueia = true }, null, pulada).Veredito);
    }

    [Fact]
    public void Marca_o_que_e_novo_desde_a_ultima_aprovada()
    {
        var etapa = Etapa("Checkagem",
            new AchadoEtapa("Checkagem", "HTTP-07", "CSP", "Medium"),
            new AchadoEtapa("Checkagem", "HTTP-08", "HSTS", "Medium"));
        var r = VereditoService.Avaliar(new PoliticaVarredura(), [etapa], [], new HashSet<string> { "Checkagem|HTTP-07" }, Agora);

        Assert.False(r.Motivos.Single(m => m.Chave == "HTTP-07").Novo);
        Assert.True(r.Motivos.Single(m => m.Chave == "HTTP-08").Novo);
    }

    [Fact]
    public void Score_abaixo_do_minimo_reprova()
    {
        var run = new RunCheckagem { ScoreSeguranca = 65 };
        var achados = Normalizador.DeCheckagem(run, new Dictionary<string, string>(), new PoliticaVarredura { ScoreMinimoCheckagem = 80 });
        var score = Assert.Single(achados);
        Assert.Equal("SCORE", score.Chave);
        Assert.Equal("Reprovado", Avaliar(null, null, new ResultadoEtapa("Checkagem", "Concluido", null, achados)).Veredito);
    }

    [Fact]
    public void Carga_acima_dos_limites()
    {
        var run = new RunCarga { TaxaErro = 5.5m, LatenciaP95Ms = 3500 };
        var achados = Normalizador.DeCarga(run, new PoliticaVarredura { MaxTaxaErroCarga = 2, MaxP95Ms = 2000 });
        Assert.Equal(["TAXA_ERRO", "P95"], achados.Select(a => a.Chave).ToArray());
    }

    [Fact]
    public void Arquivos_agrupa_linhas_do_mesmo_arquivo_pela_chave_sem_linha()
    {
        var run = new RunArquivos
        {
            Achados =
            [
                new() { RegraCodigo = "COD-CODIGOSENHA", Local = "src/A.cs:10", Titulo = "x", Severidade = "Medium" },
                new() { RegraCodigo = "COD-CODIGOSENHA", Local = "src/A.cs:42", Titulo = "x", Severidade = "Medium" },
                new() { RegraCodigo = "SITE-ENV", Local = "http://h:8080/.env", Titulo = "env", Severidade = "Critical" },
            ],
        };
        var achados = Normalizador.DeArquivos(run);
        Assert.Equal(2, achados.Count);
        Assert.Contains(achados, a => a.Chave == "COD-CODIGOSENHA|src/A.cs");
        Assert.Contains(achados, a => a.Chave == "SITE-ENV|http://h:8080/.env"); // porta não é número de linha
    }
}
