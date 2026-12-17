using System.Text.Json.Nodes;
using RadTestSecurity.Api.Validacao;

namespace RadTestSecurity.Tests;

public class FuzzOpenApiTests
{
    private const string Contrato = """
        {
          "openapi": "3.0.1",
          "paths": {
            "/api/clientes/{id}": {
              "get": { "parameters": [ { "name": "id", "in": "path", "required": true, "schema": { "type": "integer" } } ] },
              "put": {
                "parameters": [ { "name": "id", "in": "path", "schema": { "type": "integer" } } ],
                "requestBody": { "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Cliente" } } } }
              },
              "delete": { "parameters": [ { "name": "id", "in": "path", "schema": { "type": "integer" } } ] }
            },
            "/api/clientes": {
              "get": { "parameters": [ { "name": "pagina", "in": "query", "schema": { "type": "integer" } },
                                       { "name": "busca", "in": "query", "schema": { "type": "string" } } ] },
              "post": { "requestBody": { "content": { "application/json": { "schema": { "$ref": "#/components/schemas/Cliente" } } } } }
            },
            "/api/pedidos/{pedidoId}/itens/{itemId}": {
              "get": { "parameters": [ { "name": "pedidoId", "in": "path", "schema": { "type": "string", "format": "uuid" } } ] }
            }
          },
          "components": { "schemas": { "Cliente": { "type": "object", "properties": {
            "nome": { "type": "string" }, "limite": { "type": "number" }, "ativo": { "type": "boolean" },
            "nascimento": { "type": "string", "format": "date" } } } } }
        }
        """;

    private static List<OperacaoContrato> Ops() => FuzzOpenApi.LerOperacoes(Contrato);

    [Fact]
    public void Le_as_operacoes_com_parametros_tipos_e_corpo()
    {
        var ops = Ops();
        Assert.Equal(6, ops.Count);

        var put = ops.Single(o => o.Metodo == "PUT");
        Assert.Equal("/api/clientes/{id}", put.Caminho);
        Assert.Equal("integer", Assert.Single(put.Rota).Tipo);
        Assert.True(put.TemCorpo);
        var corpo = Assert.IsType<JsonObject>(put.CorpoExemplo);
        Assert.Equal(["nome", "limite", "ativo", "nascimento"], corpo.Select(p => p.Key));

        var lista = ops.Single(o => o.Metodo == "GET" && o.Caminho == "/api/clientes");
        Assert.Equal(["integer", "string"], lista.Query.Select(q => q.Tipo));

        // parâmetro que está no caminho mas não foi declarado entra como string
        var itens = ops.Single(o => o.Caminho.Contains("itens"));
        Assert.Equal("uuid", itens.Rota.Single(p => p.Nome == "pedidoId").Tipo);
        Assert.Equal("string", itens.Rota.Single(p => p.Nome == "itemId").Tipo);
    }

    [Fact]
    public void Contrato_invalido_nao_quebra() =>
        Assert.Empty(FuzzOpenApi.LerOperacoes("<!doctype html><html></html>"));

    [Fact]
    public void Altera_um_parametro_por_vez_e_mantem_os_outros_validos()
    {
        var itens = Ops().Single(o => o.Caminho.Contains("itens"));
        var casos = FuzzOpenApi.Casos(itens);

        Assert.Contains(casos, c => c.CaminhoEQuery == "/api/pedidos/nao-e-guid/itens/teste");
        Assert.Contains(casos, c => c.CaminhoEQuery.StartsWith("/api/pedidos/00000000-0000-0000-0000-000000000001/itens/AAAA"));
        Assert.All(casos, c => Assert.Null(c.Corpo));   // GET não leva corpo
    }

    [Fact]
    public void Corpo_tem_json_quebrado_tipo_errado_e_campo_nulo_dentro_do_teto()
    {
        var post = Ops().Single(o => o.Metodo == "POST");
        var casos = FuzzOpenApi.Casos(post);

        Assert.True(casos.Count <= FuzzOpenApi.MaxCasosPorOperacao);
        Assert.Contains(casos, c => c.Corpo == "{" && c.Invalido);
        Assert.Contains(casos, c => c.Descricao == "campo limite = texto no lugar de número" && c.Invalido
                                    && JsonNode.Parse(c.Corpo!)!["limite"]!.GetValue<string>() == "abc");
        Assert.Contains(casos, c => c.Descricao.StartsWith("campo ativo ="));
        Assert.Contains(casos, c => c.Descricao.StartsWith("campo nascimento ="));   // todo campo ganha pelo menos um caso
    }

    [Fact]
    public void Query_ruim_vai_escapada()
    {
        var lista = Ops().Single(o => o.Metodo == "GET" && o.Caminho == "/api/clientes");
        var casos = FuzzOpenApi.Casos(lista);
        Assert.Contains(casos, c => c.CaminhoEQuery == "/api/clientes?pagina=-1");
        Assert.Contains(casos, c => c.CaminhoEQuery.StartsWith("/api/clientes?busca=%C3%A7"));
    }

    private static readonly CasoFuzz Invalido = new("corpo JSON quebrado ({)", "/api/x", "{", Invalido: true);
    private static readonly CasoFuzz Neutro = new("objeto vazio ({})", "/api/x", "{}", Invalido: false);

    [Theory]
    [InlineData(400, "{\"errors\":{\"limite\":[\"inválido\"]}}", null)]
    [InlineData(404, "", null)]
    [InlineData(500, "{\"title\":\"An error occurred\"}", FalhaFuzz.Erro500)]
    [InlineData(500, "System.FormatException: Input string was not in a correct format.\n   at Crm.Api.Controllers.ClientesController.Get(String id)", FalhaFuzz.VazouDetalhe)]
    [InlineData(400, "Microsoft.Data.SqlClient.SqlException: Invalid column name 'xpto'", FalhaFuzz.VazouDetalhe)]
    public void Avalia_a_resposta(int aStatus, string aCorpo, FalhaFuzz? aEsperado) =>
        Assert.Equal(aEsperado, FuzzOpenApi.Avaliar("GET", Neutro, aStatus, aCorpo, TimeSpan.FromMilliseconds(50)));

    [Fact]
    public void Escrita_que_aceita_corpo_invalido_e_falha_mas_GET_nao()
    {
        Assert.Equal(FalhaFuzz.AceitouInvalido, FuzzOpenApi.Avaliar("POST", Invalido, 201, "{\"id\":9}", TimeSpan.Zero));
        Assert.Null(FuzzOpenApi.Avaliar("POST", Neutro, 201, "{\"id\":9}", TimeSpan.Zero));
        Assert.Null(FuzzOpenApi.Avaliar("GET", Invalido, 200, "[]", TimeSpan.Zero));
    }

    [Fact]
    public void Resposta_lenta_e_falha_baixa()
    {
        var f = FuzzOpenApi.Avaliar("GET", Neutro, 200, "[]", TimeSpan.FromSeconds(9));
        Assert.Equal(FalhaFuzz.Lento, f);
        Assert.Equal("Low", FuzzOpenApi.Severidade(f!.Value));
    }

    [Fact]
    public void Mensagem_comum_com_a_palavra_erro_nao_e_vazamento() =>
        Assert.Null(FuzzOpenApi.TrechoVazado("{\"mensagem\":\"Erro ao salvar: o campo nome é obrigatório\"}"));
}
