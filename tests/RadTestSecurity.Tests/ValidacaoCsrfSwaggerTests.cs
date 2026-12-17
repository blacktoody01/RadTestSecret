using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Validacao;
using RadTestSecurity.Api.Varredura;
using RadTestSecurity.Api.Workers;

namespace RadTestSecurity.Tests;

/// <summary>
/// Falsos positivos vistos no RadLicença (Validação 1040):
/// 15 escritas barradas pelo CSRF viravam "gravou sem login", e o Swagger aberto em Dev vinha High.
/// </summary>
public class ValidacaoCsrfSwaggerTests
{
    private static readonly DateTime Agora = new(2026, 12, 14, 12, 0, 0, DateTimeKind.Utc);

    [Theory]
    [InlineData("""{"codigo":"csrf_invalido","mensagem":"Token CSRF ausente ou inválido.","traceId":"0HN:5"}""")]  // RadLicença (double-submit próprio)
    [InlineData("The required antiforgery request token \"__RequestVerificationToken\" is not present.")]            // ASP.NET antiforgery
    [InlineData("""{"message":"CSRF token mismatch."}""")]                                                            // Laravel 419
    [InlineData("Invalid XSRF token")]
    public void Recusa_de_csrf_e_reconhecida(string aCorpo) =>
        Assert.True(ValidacaoJobWorker.EhRecusaCsrf(aCorpo));

    [Theory]
    [InlineData("""{"errors":{"Nome":["O campo Nome é obrigatório."]},"status":400}""")]   // validação do body: continua suspeito
    [InlineData("")]
    [InlineData(null)]
    public void Erro_de_validacao_do_body_nao_e_csrf(string? aCorpo) =>
        Assert.False(ValidacaoJobWorker.EhRecusaCsrf(aCorpo));

    [Theory]
    [InlineData(TipoExposicao.SwaggerUi, "Dev", "Low")]
    [InlineData(TipoExposicao.ContratoOpenApi, "Dev", "Low")]
    [InlineData(TipoExposicao.ContratoOpenApi, "Homolog", "High")]
    [InlineData(TipoExposicao.SwaggerUi, "Cliente", "High")]
    [InlineData(TipoExposicao.AppSettings, "Dev", "High")]     // config exposta nunca é aceitável
    [InlineData(TipoExposicao.WebConfig, "Dev", "High")]
    public void Swagger_so_e_alerta_em_dev(TipoExposicao aTipo, string aAmbiente, string aEsperado) =>
        Assert.Equal(aEsperado, DetectorExposicao.Impacto(aTipo, aAmbiente));

    [Fact]
    public void Swagger_aberto_em_dev_nao_reprova_a_varredura()
    {
        var run = new RunValidacao
        {
            Resultados =
            [
                new() { TipoProva = "Exposicao", Metodo = "GET", Rota = "http://127.0.0.1:5219/swagger/v1/swagger.json", Conseguiu = true, Impacto = "Low" },
                // escrita barrada pelo CSRF: Conseguiu = false, não chega ao veredito
                new() { TipoProva = "GravacaoSemAuth", Metodo = "POST", Rota = "/api/admin/clientes", Conseguiu = false, StatusHttp = 400, Impacto = "Info" },
            ]
        };

        var etapa = new ResultadoEtapa("Validacao", "Concluido", "ok", Normalizador.DeValidacao(run));
        var r = VereditoService.Avaliar(new PoliticaVarredura(), [etapa], [], new HashSet<string>(), Agora);

        Assert.Equal("Aprovado", r.Veredito);
        Assert.Equal(0, r.Bloqueios);
    }
}
