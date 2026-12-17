using RadTestSecurity.Api.Validacao;

namespace RadTestSecurity.Tests;

public class DetectorExposicaoTests
{
    // index.html do Vite em dev: é o que a SPA devolve para qualquer caminho
    private const string IndexVite = """
        <!DOCTYPE html>
        <html lang="pt-BR">
          <head>
            <script type="module">import { injectIntoGlobalHook } from "/@react-refresh";</script>
            <script type="module" src="/@vite/client"></script>
            <title>DashBoard</title>
          </head>
          <body><div id="root"></div><script type="module" src="/src/main.tsx"></script></body>
        </html>
        """;

    private const string SwaggerUi = """
        <!DOCTYPE html><html><head><link rel="stylesheet" type="text/css" href="./swagger-ui.css"></head>
        <body><div id="swagger-ui"></div><script>window.ui = SwaggerUIBundle({ url: "/swagger/v1/swagger.json" })</script></body></html>
        """;

    [Theory]
    [InlineData("/swagger", TipoExposicao.SwaggerUi)]
    [InlineData("/swagger/index.html", TipoExposicao.SwaggerUi)]
    [InlineData("/swagger/v1/swagger.json", TipoExposicao.ContratoOpenApi)]
    [InlineData("/appsettings.json", TipoExposicao.AppSettings)]
    [InlineData("/appsettings.Development.json", TipoExposicao.AppSettings)]
    [InlineData("/web.config", TipoExposicao.WebConfig)]
    [InlineData("https://api.x/swagger/v1/swagger.json?v=1", TipoExposicao.ContratoOpenApi)]
    public void Reconhece_o_tipo_pelo_caminho(string aCaminho, TipoExposicao aEsperado) =>
        Assert.Equal(aEsperado, DetectorExposicao.TipoDoCaminho(aCaminho));

    [Theory]
    [InlineData(TipoExposicao.SwaggerUi)]
    [InlineData(TipoExposicao.ContratoOpenApi)]
    [InlineData(TipoExposicao.AppSettings)]
    [InlineData(TipoExposicao.WebConfig)]
    public void Index_da_SPA_com_200_nao_e_exposicao(TipoExposicao aTipo)
    {
        Assert.False(DetectorExposicao.EstaExposto(200, IndexVite, aTipo, IndexVite, out var front));
        Assert.True(front);
    }

    [Fact]
    public void Index_da_SPA_nao_e_exposicao_mesmo_sem_referencia()
    {
        Assert.False(DetectorExposicao.EstaExposto(200, IndexVite, TipoExposicao.AppSettings, null, out var front));
        Assert.True(front);
    }

    [Fact]
    public void Swagger_UI_de_verdade_e_exposicao()
    {
        Assert.True(DetectorExposicao.EstaExposto(200, SwaggerUi, TipoExposicao.SwaggerUi, IndexVite, out var front));
        Assert.False(front);
    }

    [Fact]
    public void Swagger_UI_igual_a_referencia_nao_conta()
    {
        // servidor que devolve o mesmo HTML para tudo: não dá para afirmar que é o Swagger
        Assert.False(DetectorExposicao.EstaExposto(200, SwaggerUi, TipoExposicao.SwaggerUi, SwaggerUi, out _));
    }

    [Fact]
    public void Contrato_OpenAPI_de_verdade_e_exposicao()
    {
        const string contrato = """{"openapi":"3.0.1","info":{"title":"API","version":"v1"},"paths":{"/api/x":{}}}""";
        Assert.True(DetectorExposicao.EstaExposto(200, contrato, TipoExposicao.ContratoOpenApi, IndexVite, out _));
    }

    [Fact]
    public void JSON_que_nao_e_contrato_nao_conta_como_contrato()
    {
        Assert.False(DetectorExposicao.EstaExposto(200, """{"erro":"nao encontrado"}""", TipoExposicao.ContratoOpenApi, null, out _));
    }

    [Fact]
    public void Appsettings_de_verdade_e_exposicao_mesmo_com_comentario()
    {
        const string appsettings = """
            {
              // conexão
              "ConnectionStrings": { "Padrao": "Server=.;Database=X;" },
              "Logging": { "LogLevel": { "Default": "Information" } },
            }
            """;
        Assert.True(DetectorExposicao.EstaExposto(200, appsettings, TipoExposicao.AppSettings, IndexVite, out _));
    }

    [Fact]
    public void Web_config_de_verdade_e_exposicao()
    {
        const string webConfig = """<?xml version="1.0" encoding="utf-8"?><configuration><system.webServer></system.webServer></configuration>""";
        Assert.True(DetectorExposicao.EstaExposto(200, webConfig, TipoExposicao.WebConfig, IndexVite, out _));
    }

    [Theory]
    [InlineData(404)]
    [InlineData(401)]
    [InlineData(0)]
    public void Status_fora_de_2xx_nunca_e_exposicao(int aStatus) =>
        Assert.False(DetectorExposicao.EstaExposto(aStatus, """{"a":1}""", TipoExposicao.AppSettings, null, out _));
}
