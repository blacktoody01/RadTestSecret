using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Sqli;

namespace RadTestSecurity.Tests;

public class InjecaoRotasTests
{
    private const string Base = "http://alvo";

    private static (string Caminho, string? Query, string? Corpo) Ler(AlvoInjecao aP, string aValor)
    {
        var req = aP.Construir(aValor);
        var uri = req.RequestUri!;
        var corpo = req.Content?.ReadAsStringAsync().Result;
        return (uri.AbsolutePath, string.IsNullOrEmpty(uri.Query) ? null : uri.Query[1..], corpo);
    }

    [Fact]
    public void Cada_id_do_caminho_vira_um_ponto_e_usa_id_real_nos_outros()
    {
        var rota = new AlvoRota { Metodo = "GET", Caminho = "/api/pedidos/{pedidoId}/{itemId}/itens" };
        var pontos = InjecaoRotas.Pontos(Base, rota, null, ["77"]);

        Assert.Equal(2, pontos.Count);
        Assert.Equal("{pedidoId} (caminho)", pontos[0].Descricao);
        Assert.Equal("{itemId} (caminho)", pontos[1].Descricao);

        // Injeta no 1º {id}; o 2º fica com o ID real 77 (não o literal {itemId})
        var p = Ler(pontos[0], "' OR 1=1--");
        Assert.Equal("/api/pedidos/' OR 1=1--/77/itens", Uri.UnescapeDataString(p.Caminho));
        // Injeta no 2º; o 1º fica com 77
        var q = Ler(pontos[1], "9 UNION SELECT 1");
        Assert.Equal("/api/pedidos/77/9 UNION SELECT 1/itens", Uri.UnescapeDataString(q.Caminho));
    }

    [Fact]
    public void Query_do_contrato_vira_um_ponto_por_parametro_mantendo_os_outros_validos()
    {
        var rota = new AlvoRota { Metodo = "GET", Caminho = "/api/pedidos" };
        var exemplo = new ExemploRequisicao("busca=teste&lojaId=1", null);
        var pontos = InjecaoRotas.Pontos(Base, rota, exemplo, []);

        Assert.Equal(2, pontos.Count);
        Assert.Contains(pontos, x => x.Descricao == "busca (query)");
        Assert.Contains(pontos, x => x.Descricao == "lojaId (query)");

        var busca = Ler(pontos.First(x => x.Descricao == "busca (query)"), "' OR 1=1--");
        var q = Uri.UnescapeDataString(busca.Query!);
        Assert.Contains("busca=' OR 1=1--", q);
        Assert.Contains("lojaId=1", q);   // o outro parâmetro continua válido
    }

    [Fact]
    public void Campo_do_corpo_vira_ponto_e_os_outros_campos_ficam_validos()
    {
        var rota = new AlvoRota { Metodo = "POST", Caminho = "/api/cargas" };
        var exemplo = new ExemploRequisicao(null, """{"filtro":"abc","pagina":1}""");
        var pontos = InjecaoRotas.Pontos(Base, rota, exemplo, []);

        Assert.Contains(pontos, x => x.Descricao == "filtro (corpo)");
        Assert.Contains(pontos, x => x.Descricao == "pagina (corpo)");

        var filtro = Ler(pontos.First(x => x.Descricao == "filtro (corpo)"), "' OR 1=1--");
        Assert.Contains("\"filtro\":\"' OR 1=1--\"", filtro.Corpo);
        Assert.Contains("\"pagina\":1", filtro.Corpo);   // o outro campo continua válido
    }

    [Fact]
    public void Sem_contrato_cai_no_palpite_marcado()
    {
        var get = InjecaoRotas.Pontos(Base, new AlvoRota { Metodo = "GET", Caminho = "/api/lookups/lojas" }, null, []);
        Assert.Single(get);
        Assert.Contains("palpite", get[0].Descricao);
        Assert.Contains("id=", Uri.UnescapeDataString(Ler(get[0], "x").Query!));

        var post = InjecaoRotas.Pontos(Base, new AlvoRota { Metodo = "POST", Caminho = "/api/x" }, null, []);
        Assert.Single(post);
        Assert.Contains("palpite", post[0].Descricao);
        Assert.Contains("\"id\":\"' OR 1=1--\"", Ler(post[0], "' OR 1=1--").Corpo);
    }

    [Fact]
    public void Baseline_do_ponto_de_caminho_e_o_id_real()
    {
        var rota = new AlvoRota { Metodo = "GET", Caminho = "/api/cargas/{id}" };
        var pontos = InjecaoRotas.Pontos(Base, rota, null, ["42"]);
        Assert.Equal("42", pontos[0].ValorBaseline);
    }
}
