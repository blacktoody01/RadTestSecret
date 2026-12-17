using System.Net;
using RadTestSecurity.Api.Checks;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Tests;

/// <summary>
/// Avisos que a ferramenta não comprova (verificação manual) ou que a própria regra aceita
/// no ambiente (HTTP e header Server em Dev) saem como Pulado: ficam no relatório,
/// mas não descontam do score (score = passou / (passou + falhou + aviso)).
/// </summary>
public class ChecagemScoreTests
{
    [Theory]
    [InlineData("Dev", StatusControle.Pulado)]
    [InlineData("Homolog", StatusControle.Aviso)]
    [InlineData("Cliente", StatusControle.Aviso)]
    public async Task Http01_http_so_e_aceito_em_dev(string aAmbiente, StatusControle aEsperado)
    {
        using var http = new HttpClient(new Responde(() => new HttpResponseMessage(HttpStatusCode.OK)));

        var r = await new HttpsCheck().ExecutarAsync(Alvo("http://192.0.2.10:5290", aAmbiente), http);

        Assert.Equal(aEsperado, r.Status);
    }

    [Theory]
    [InlineData("Dev", StatusControle.Pulado)]
    [InlineData("Homolog", StatusControle.Falhou)]
    public async Task Http09_header_server_so_e_aceito_em_dev(string aAmbiente, StatusControle aEsperado)
    {
        using var http = new HttpClient(new Responde(() =>
        {
            var res = new HttpResponseMessage(HttpStatusCode.OK);
            res.Headers.TryAddWithoutValidation("Server", "Microsoft-IIS/10.0");
            return res;
        }));

        var r = await new XPoweredByCheck().ExecutarAsync(Alvo("http://alvo.test", aAmbiente), http);

        Assert.Equal(aEsperado, r.Status);
        Assert.Contains("Microsoft-IIS", r.Evidencia);   // continua registrado no relatório
    }

    [Fact]
    public async Task Frt02_verificacao_manual_nao_conta_no_score()
    {
        using var http = new HttpClient(new Responde(() => new HttpResponseMessage(HttpStatusCode.OK)));

        var r = await new StorageTokenCheck().ExecutarAsync(Alvo("http://alvo.test", "Dev"), http);

        Assert.Equal(StatusControle.Pulado, r.Status);
        Assert.StartsWith("Verificação manual", r.Detalhe);
    }

    [Fact]
    public async Task Cfg01_checklist_manual_nao_conta_no_score()
    {
        using var http = new HttpClient(new Responde(() => new HttpResponseMessage(HttpStatusCode.OK)));

        var r = await new PoolIsoladoCheck().ExecutarAsync(Alvo("http://alvo.test", "Cliente"), http);

        Assert.Equal(StatusControle.Pulado, r.Status);
        Assert.NotNull(r.Recomendacao);                   // o checklist continua aparecendo
    }

    private static Alvo Alvo(string aUrl, string aAmbiente) =>
        new() { Nome = "x", UrlBase = aUrl, Ambiente = aAmbiente };

    private sealed class Responde(Func<HttpResponseMessage> aResposta) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage aReq, CancellationToken aCt) =>
            Task.FromResult(aResposta());
    }
}
