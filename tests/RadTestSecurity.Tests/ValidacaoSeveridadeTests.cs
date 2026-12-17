using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Varredura;

namespace RadTestSecurity.Tests;

// Leitura/token sem login: o veredito usa o Impacto que o worker definiu.
// Dado publico -> Low (so alerta); dado pessoal -> Critical (reprova).
public class ValidacaoSeveridadeTests
{
    private static readonly DateTime Agora = new(2026, 12, 9, 12, 0, 0, DateTimeKind.Utc);

    private static RunValidacao Run(params ResultadoValidacao[] aResultados) =>
        new() { Resultados = aResultados.ToList() };

    private static ResultadoValidacao Prova(string aTipo, string aImpacto) =>
        new() { TipoProva = aTipo, Metodo = "GET", Rota = "/api/x", Conseguiu = true, Impacto = aImpacto };

    private static ResultadoVeredito Avaliar(RunValidacao aRun)
    {
        var etapa = new ResultadoEtapa("Validacao", "Concluido", "ok", Normalizador.DeValidacao(aRun));
        return VereditoService.Avaliar(new PoliticaVarredura(), new[] { etapa }, [], new HashSet<string>(), Agora);
    }

    [Theory]
    [InlineData("LeituraSemAuth", "Low")]
    [InlineData("LeituraSemAuth", "Critical")]
    [InlineData("TokenInvalido", "Low")]
    [InlineData("TokenInvalido", "Critical")]
    public void Severidade_vem_do_impacto(string tipo, string impacto)
    {
        var achados = Normalizador.DeValidacao(Run(Prova(tipo, impacto)));
        var achado = Assert.Single(achados);
        Assert.Equal(impacto, achado.Severidade);
    }

    [Fact]
    public void Leitura_publica_Low_nao_reprova()
    {
        var r = Avaliar(Run(Prova("LeituraSemAuth", "Low"), Prova("TokenInvalido", "Low")));
        Assert.Equal("Aprovado", r.Veredito);
        Assert.Equal(0, r.Bloqueios);
    }

    [Fact]
    public void Leitura_de_dado_pessoal_Critical_reprova()
    {
        var r = Avaliar(Run(Prova("LeituraSemAuth", "Critical")));
        Assert.Equal("Reprovado", r.Veredito);
        Assert.True(r.Bloqueios >= 1);
    }
}
