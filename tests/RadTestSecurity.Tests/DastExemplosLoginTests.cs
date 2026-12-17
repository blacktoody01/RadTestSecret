using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Tests;

public class DastExemplosLoginTests
{
    private const string OpenApi3 = """
        {
          "openapi": "3.0.1",
          "paths": {
            "/api/clientes": {
              "get": { "parameters": [
                { "name": "busca", "in": "query", "schema": { "type": "string" } },
                { "name": "pagina", "in": "query", "schema": { "type": "integer" } } ] },
              "post": { "requestBody": { "content": { "application/json": {
                "schema": { "$ref": "#/components/schemas/ClienteDto" } } } } }
            },
            "/api/clientes/{clienteId}": {
              "put": { "requestBody": { "$ref": "#/components/requestBodies/Cliente" } }
            }
          },
          "components": {
            "requestBodies": { "Cliente": { "content": { "application/json; charset=utf-8": {
              "schema": { "$ref": "#/components/schemas/ClienteDto" } } } } },
            "schemas": {
              "ClienteDto": { "type": "object", "properties": {
                "nome": { "type": "string" },
                "email": { "type": "string", "format": "email" },
                "idade": { "type": "integer" },
                "tipo": { "type": "string", "enum": ["PF", "PJ"] },
                "enderecos": { "type": "array", "items": { "$ref": "#/components/schemas/Endereco" } },
                "pai": { "$ref": "#/components/schemas/ClienteDto" } } },
              "Endereco": { "type": "object", "properties": { "cep": { "type": "string", "example": "01001-000" } } }
            }
          }
        }
        """;

    [Fact]
    public void Monta_querystring_e_corpo_do_openapi3_resolvendo_refs()
    {
        var ex = ExemplosOpenApi.Montar(OpenApi3);

        Assert.Equal("busca=teste&pagina=1", ex[ExemplosOpenApi.Chave("GET", "/api/clientes")].Query);

        var corpo = JsonDocument.Parse(ex[ExemplosOpenApi.Chave("POST", "/api/clientes")].CorpoJson!).RootElement;
        Assert.Equal("teste@exemplo.com", corpo.GetProperty("email").GetString());
        Assert.Equal(1, corpo.GetProperty("idade").GetInt32());
        Assert.Equal("PF", corpo.GetProperty("tipo").GetString());
        Assert.Equal("01001-000", corpo.GetProperty("enderecos")[0].GetProperty("cep").GetString());
        Assert.True(corpo.TryGetProperty("pai", out _));   // referência recursiva não trava

        // requestBody por $ref e parâmetro de rota com outro nome
        Assert.NotNull(ex[ExemplosOpenApi.Chave("PUT", "/api/clientes/{id}")].CorpoJson);
    }

    [Fact]
    public void Monta_corpo_do_swagger2_e_ignora_contrato_invalido()
    {
        const string swagger2 = """
            { "swagger": "2.0", "paths": { "/api/login": { "post": { "parameters": [
              { "name": "dto", "in": "body", "schema": { "$ref": "#/definitions/Login" } } ] } } },
              "definitions": { "Login": { "properties": { "usuario": { "type": "string" }, "senha": { "type": "string", "format": "password" } } } } }
            """;
        var corpo = JsonDocument.Parse(ExemplosOpenApi.Montar(swagger2)[ExemplosOpenApi.Chave("POST", "/api/login")].CorpoJson!).RootElement;
        Assert.Equal("teste", corpo.GetProperty("usuario").GetString());

        Assert.Empty(ExemplosOpenApi.Montar("<html>não é json</html>"));
        Assert.Empty(ExemplosOpenApi.Montar("""{"openapi":"3.0.1"}"""));
    }

    [Fact]
    public void Rotas_de_login_vem_do_cadastro_com_padrao_no_fim()
    {
        var alvo = new Alvo
        {
            UrlBase = "http://x",
            Rotas =
            [
                new AlvoRota { Metodo = "POST", Caminho = "/api/customer/login" },
                new AlvoRota { Metodo = "POST", Caminho = "/api/auth/login-suporte" },
                new AlvoRota { Metodo = "POST", Caminho = "/api/v2/sessions/signin" },
                new AlvoRota { Metodo = "GET", Caminho = "/api/auth/login" },
                new AlvoRota { Metodo = "POST", Caminho = "/api/clientes" },
            ],
        };
        Assert.Equal(["/api/v2/sessions/signin", "/api/auth/login", "/api/customer/login"], LoginAlvo.RotasDeLogin(alvo));
    }

    [Fact]
    public async Task Login_acha_o_formato_do_corpo_e_para_na_primeira_recusa()
    {
        var chamadas = new List<string>();
        var http = new HttpClient(new FakeHandler(async req =>
        {
            var corpo = await req.Content!.ReadAsStringAsync();
            chamadas.Add(corpo);
            if (!corpo.Contains("\"username\"")) return new HttpResponseMessage(HttpStatusCode.BadRequest);
            return corpo.Contains("certa")
                ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("""{"data":{"accessToken":"eyJhbGciOiJIUzI1NiJ9.abc.def"}}""") }
                : new HttpResponseMessage(HttpStatusCode.Unauthorized);
        }));
        var alvo = new Alvo { Nome = "fake", UrlBase = "http://alvo.test" };

        var sessao = await LoginAlvo.EntrarAsync(http, alvo, "lab", "certa", NullLogger.Instance);
        Assert.Equal("Authorization", sessao!.Cabecalho);
        Assert.Equal("Bearer eyJhbGciOiJIUzI1NiJ9.abc.def", sessao.Valor);
        Assert.DoesNotContain("eyJ", sessao.ToString());   // nunca imprime o token

        chamadas.Clear();
        Assert.Null(await LoginAlvo.EntrarAsync(http, alvo, "lab", "errada", NullLogger.Instance));
        Assert.Single(chamadas);                            // username/password é o 1º formato → 401 → para na hora
    }

    private sealed class FakeHandler(Func<HttpRequestMessage, Task<HttpResponseMessage>> aResponder) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            aResponder(request);
    }
}
