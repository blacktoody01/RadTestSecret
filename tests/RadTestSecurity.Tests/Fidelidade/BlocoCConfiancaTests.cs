using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Varredura;
using RadTestSecurity.Api.Workers;

namespace RadTestSecurity.Tests.Fidelidade;

/// <summary>Bloco C — confiança e confirmação dupla.</summary>
public class BlocoCConfiancaTests
{
    private static readonly DateTime Agora = new(2026, 12, 21, 12, 0, 0, DateTimeKind.Utc);

    private static ResultadoEtapa Etapa(string aTipo, params AchadoEtapa[] aAchados) =>
        new(aTipo, "Concluido", "ok", aAchados.ToList());

    private static ResultadoVeredito Avaliar(bool aSoConfirmado, params ResultadoEtapa[] aEtapas) =>
        VereditoService.Avaliar(new PoliticaVarredura(), aEtapas, [], new HashSet<string>(), Agora, null, aSoConfirmado);

    [Fact]
    public async Task Prova_estavel_vira_Confirmado()
    {
        var chamadas = 0;
        var r = await ConfirmadorAchado.ConfirmarAsync(_ =>
        {
            chamadas++;
            // corpo muda só no que o normalizador ignora (guid e data)
            return Task.FromResult((200, $"{{\"id\":\"{Guid.NewGuid()}\",\"em\":\"{DateTime.UtcNow:O}\",\"senha\":\"***\"}}"));
        }, CancellationToken.None);

        Assert.True(r.Confirmado);
        Assert.Equal(2, chamadas);
        Assert.StartsWith("200|", r.Assinatura);
    }

    [Fact]
    public async Task Prova_que_alterna_200_e_500_fica_Suspeita()
    {
        var status = new Queue<int>([200, 500]);
        var r = await ConfirmadorAchado.ConfirmarAsync(_ => Task.FromResult((status.Dequeue(), "corpo")), CancellationToken.None);

        Assert.False(r.Confirmado);
        Assert.StartsWith("200|", r.Assinatura);
    }

    [Fact]
    public async Task Confirmador_respeita_cancelamento()
    {
        using var cts = new CancellationTokenSource();
        var tarefa = ConfirmadorAchado.ConfirmarAsync(_ => { cts.Cancel(); return Task.FromResult((200, "x")); }, cts.Token);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => tarefa);
    }

    [Fact]
    public void Run_com_Critico_Suspeita_fica_Aprovado_com_ressalvas()
    {
        var r = Avaliar(true, Etapa("Arquivos",
            new AchadoEtapa("Arquivos", "SITE-ENV|/.env", ".env exposto", "Critical", Confianca: "Suspeita")));

        Assert.Equal("Ressalvas", r.Veredito);
        Assert.Equal(0, r.Bloqueios);
        var m = Assert.Single(r.Motivos);
        Assert.Equal("Ressalva", m.Nivel);
        Assert.Equal("suspeita, não reproduziu", m.Justificativa);
        Assert.Contains("suspeita, não reproduziu", m.Titulo);
    }

    [Fact]
    public void Critico_Confirmado_continua_reprovando()
    {
        var r = Avaliar(true, Etapa("SqliLab",
            new AchadoEtapa("SqliLab", "UnionBased|GET /x", "SQLi", "Critical", Confianca: "Confirmado")));
        Assert.Equal("Reprovado", r.Veredito);
    }

    [Fact]
    public void Alto_sem_confirmacao_nao_reprova_com_a_flag()
    {
        var alto = new AchadoEtapa("Checkagem", "HTTP-07", "CSP", "High", Confianca: "Heuristico");
        Assert.Equal("Ressalvas", Avaliar(true, Etapa("Checkagem", alto)).Veredito);
        Assert.Equal("Reprovado", Avaliar(false, Etapa("Checkagem", alto)).Veredito);
    }

    [Fact]
    public void Sem_a_flag_a_politica_anterior_fica_intacta()
    {
        var r = Avaliar(false, Etapa("Arquivos",
            new AchadoEtapa("Arquivos", "SITE-ENV|/.env", ".env exposto", "Critical", Confianca: "Suspeita")));
        Assert.Equal("Reprovado", r.Veredito);
    }

    [Fact]
    public void Gatilho_de_politica_Bloqueia_true_nao_depende_de_confianca()
    {
        // Score abaixo do mínimo é métrica do run, não achado instável: continua reprovando.
        var r = Avaliar(true, Etapa("Checkagem", new AchadoEtapa("Checkagem", "SCORE", "Score 40", "High", Bloqueia: true)));
        Assert.Equal("Reprovado", r.Veredito);
    }

    [Fact]
    public void Dast_high_so_conta_para_o_teto_quando_confirmado()
    {
        var suspeitos = Enumerable.Range(1, 5)
            .Select(i => new AchadoEtapa("Dast", $"XSS|/p{i}", $"XSS {i}", "High", Confianca: "Provavel")).ToArray();
        Assert.Equal("Ressalvas", Avaliar(true, Etapa("Dast", suspeitos)).Veredito);
        Assert.Equal("Reprovado", Avaliar(false, Etapa("Dast", suspeitos)).Veredito);
    }

    [Fact]
    public void Aceite_veredito_nao_reprova_por_achado_instavel()
    {
        var r = Avaliar(true,
            Etapa("Arquivos", new AchadoEtapa("Arquivos", "SITE-GIT|/.git/HEAD", ".git", "Critical", Confianca: "Suspeita")),
            Etapa("Validacao", new AchadoEtapa("Validacao", "AcessoCruzado|GET /p/1", "IDOR", "High", Confianca: "Suspeita")),
            Etapa("Checkagem", new AchadoEtapa("Checkagem", "HTTP-07", "CSP", "Medium", Confianca: "Heuristico")));

        Assert.NotEqual("Reprovado", r.Veredito);
        Assert.Equal(3, r.Ressalvas);
    }

    [Theory]
    [InlineData("Critical")]
    [InlineData("High")]
    [InlineData("Medium")]
    public void Provavel_vira_ressalva_e_nunca_reprova(string aSeveridade)
    {
        var r = Avaliar(true, Etapa("Dast",
            new AchadoEtapa("Dast", "SQLi|/x", "SQL Injection (ZAP)", aSeveridade, Confianca: "Provavel")));

        Assert.Equal("Ressalvas", r.Veredito);
        var m = Assert.Single(r.Motivos);
        Assert.Equal("Ressalva", m.Nivel);
        if (aSeveridade != "Medium")
            Assert.Equal("provável (DAST/Fuzzing), não reproduzido", m.Justificativa);
    }

    [Fact]
    public void Provavel_do_fuzzing_tem_texto_proprio_e_Suspeita_mantem_o_dela()
    {
        var r = Avaliar(true,
            Etapa("Validacao", new AchadoEtapa("Validacao", "Fuzzing|POST /a", "Fuzzing", "High", Confianca: "Provavel")),
            Etapa("Arquivos", new AchadoEtapa("Arquivos", "SITE-ENV|/.env", ".env", "Critical", Confianca: "Suspeita")));

        Assert.Equal("Ressalvas", r.Veredito);
        Assert.Contains(r.Motivos, m => m.Justificativa == VereditoService.ProvavelNaoReproduzido);
        Assert.Contains(r.Motivos, m => m.Justificativa == VereditoService.SuspeitaNaoReproduziu);
    }

    [Fact]
    public void Sem_a_flag_Provavel_alto_continua_reprovando_como_antes()
    {
        var r = Avaliar(false, Etapa("Validacao",
            new AchadoEtapa("Validacao", "Fuzzing|POST /a", "Fuzzing", "High", Confianca: "Provavel")));
        Assert.Equal("Reprovado", r.Veredito);
    }

    [Fact]
    public void ComConfianca_preenche_100_por_cento_com_a_confianca_do_classificador()
    {
        var achados = VarreduraWorker.ComConfianca([
            new AchadoEtapa("SqliLab", "UnionBased|GET /x", "SQLi", "Critical"),
            new AchadoEtapa("Checkagem", "HTTP-07", "CSP", "High"),
            new AchadoEtapa("Dast", "XSS|/p", "XSS", "High"),
            new AchadoEtapa("Arquivos", "SITE-ENV|/.env", ".env", "Critical", Confianca: "Suspeita"),
        ]);

        Assert.All(achados, a => Assert.NotNull(a.Confianca));
        Assert.Equal(["Confirmado", "Heuristico", "Provavel", "Suspeita"], achados.Select(a => a.Confianca));
    }
}
