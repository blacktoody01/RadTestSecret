using System.Net;
using System.Text;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Sqli;
using RadTestSecurity.Api.Validacao;
// Bloco B: Models.SessaoAlvo (novo, matriz de autenticação) convive com este; aqui é o antigo.
using SessaoAlvo = RadTestSecurity.Api.Services.SessaoAlvo;

namespace RadTestSecurity.Tests;

public class ProvaAutorizacaoTests
{
    [Theory]
    [InlineData("""[{"id":1,"nome":"a"},{"id":2}]""", "1,2")]
    [InlineData("""{"items":[{"Id":"abc"},{"Id":"def"}],"total":2}""", "abc,def")]
    [InlineData("""{"data":[{"codigo":"001"}]}""", "001")]
    [InlineData("""{"nome":"objeto solto"}""", "")]
    [InlineData("não é json", "")]
    public void Extrai_ids_das_listagens(string aJson, string aEsperado)
    {
        var ids = ProvaAutorizacao.ExtrairIds(aJson).OrderBy(x => x).ToList();
        Assert.Equal(aEsperado, string.Join(",", ids));
    }

    [Fact]
    public void Pareia_detalhe_com_listagem()
    {
        var rotas = new List<AlvoRota>
        {
            new() { Caminho = "/api/clientes" },
            new() { Caminho = "/api/clientes/{id}" },
            new() { Caminho = "/api/pedidos/{id}/itens" },   // parâmetro no meio: fora
            new() { Caminho = "/api/notas/{id:int}" },       // sem listagem: fora
        };
        var par = Assert.Single(ProvaAutorizacao.ParearRotas(rotas));
        Assert.Equal(("/api/clientes/{id}", "/api/clientes"), (par.Detalhe.Caminho, par.Listagem.Caminho));
    }

    [Fact]
    public void Monta_url_do_detalhe()
    {
        Assert.Equal("http://h/api/clientes/7", ProvaAutorizacao.UrlDetalhe("http://h/", "/api/clientes/{id:int}", "7"));
    }

    [Theory]
    [InlineData(200, """{"id":7,"nome":"Ana"}""", true)]
    [InlineData(404, """{"erro":"não encontrado"}""", false)]
    [InlineData(403, "", false)]
    [InlineData(200, """{"id":8,"nome":"Outro"}""", false)]
    public void Decide_se_b_recebeu_o_registro(int aStatusB, string aCorpoB, bool aEsperado)
    {
        var a = new RespostaHttp(200, """{"id":7,"nome":"Ana"}""", 10);
        Assert.Equal(aEsperado, ProvaAutorizacao.BRecebeuORegistro(a, new RespostaHttp(aStatusB, aCorpoB, 10), "7"));
    }

    // ─── Ponta a ponta com uma API falsa ────────────────────────

    private static Alvo AlvoFalso(bool aIsolada) => new()
    {
        UrlBase = "http://alvo.teste",
        CredencialLab2Isolada = aIsolada,
        Rotas =
        [
            new() { Metodo = "GET", Caminho = "/api/clientes", TipoRota = "Autenticada" },
            new() { Metodo = "GET", Caminho = "/api/clientes/{id}", TipoRota = "Autenticada" },
        ],
    };

    private static readonly SessaoAlvo A = new("Authorization", "Bearer token-a", "/login");
    private static readonly SessaoAlvo B = new("Authorization", "Bearer token-b", "/login");

    [Fact]
    public async Task Api_sem_checagem_de_dono_e_comprovada()
    {
        var http = new HttpClient(new ApiFalsa(confereDono: false));
        var r = await ProvaAutorizacao.ExecutarAsync(http, AlvoFalso(false), A, B, CancellationToken.None);
        var prova = Assert.Single(r, x => x.Conseguiu);
        Assert.Equal(ProvaAutorizacao.TipoAcessoCruzado, prova.TipoProva);
        Assert.Equal("High", prova.Impacto);
        Assert.Contains("registro 1", prova.Detalhe);
    }

    [Fact]
    public async Task Api_que_confere_dono_passa()
    {
        var http = new HttpClient(new ApiFalsa(confereDono: true));
        var r = await ProvaAutorizacao.ExecutarAsync(http, AlvoFalso(false), A, B, CancellationToken.None);
        var x = Assert.Single(r);
        Assert.False(x.Conseguiu);
        Assert.Contains("barrado", x.Detalhe);
    }

    [Fact]
    public async Task Empresas_diferentes_com_a_mesma_listagem_e_critico()
    {
        var http = new HttpClient(new ApiFalsa(confereDono: true, listagemIgual: true));
        var r = await ProvaAutorizacao.ExecutarAsync(http, AlvoFalso(true), A, B, CancellationToken.None);
        var x = Assert.Single(r, y => y.TipoProva == ProvaAutorizacao.TipoListagemCompartilhada);
        Assert.True(x.Conseguiu);
        Assert.Equal("Critical", x.Impacto);
    }

    /// Perfil A é dono dos clientes 1 e 2; Perfil B do cliente 3.
    private sealed class ApiFalsa(bool confereDono, bool listagemIgual = false) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage aReq, CancellationToken aCt)
        {
            Assert.Equal(HttpMethod.Get, aReq.Method); // só leitura
            var ehA = aReq.Headers.Authorization?.Parameter == "token-a";
            var caminho = aReq.RequestUri!.AbsolutePath;
            var dono = new Dictionary<string, bool> { ["1"] = true, ["2"] = true, ["3"] = false }; // true = do A

            (HttpStatusCode, string) resp;
            if (caminho == "/api/clientes")
                resp = (HttpStatusCode.OK, ehA || listagemIgual ? """[{"id":1},{"id":2}]""" : """[{"id":3}]""");
            else
            {
                var id = caminho.Split('/').Last();
                var podeVer = !confereDono || dono[id] == ehA;
                resp = podeVer ? (HttpStatusCode.OK, $$"""{"id":{{id}},"nome":"Cliente {{id}}"}""") : (HttpStatusCode.NotFound, "");
            }
            return Task.FromResult(new HttpResponseMessage(resp.Item1) { Content = new StringContent(resp.Item2, Encoding.UTF8, "application/json") });
        }
    }
}
