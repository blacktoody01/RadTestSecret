using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Tests;

public class EscopoAlvoTests
{
    private static RegrasEscopo Regras(string aHost, bool aPermitirPrivados = false) =>
        new([aHost], aPermitirPrivados, 2_000_000, 5, false);

    [Fact]
    public async Task BloqueiaMetadataDaNuvemPorIp()
    {
        var veredito = await EscopoAlvo.ValidarAsync(
            new Uri("http://169.254.169.254/latest/meta-data"), Regras("169.254.169.254"), CancellationToken.None);

        Assert.False(veredito.Permitido);
        Assert.Contains("metadata", veredito.Motivo);
    }

    [Fact]
    public async Task BloqueiaLoopbackPorIp()
    {
        var veredito = await EscopoAlvo.ValidarAsync(
            new Uri("http://127.0.0.1:8080/"), Regras("127.0.0.1"), CancellationToken.None);

        Assert.False(veredito.Permitido);
        Assert.Contains("loopback", veredito.Motivo);
    }

    [Fact]
    public async Task BloqueiaRedePrivadaPorIp()
    {
        var veredito = await EscopoAlvo.ValidarAsync(
            new Uri("http://10.0.0.5/"), Regras("10.0.0.5"), CancellationToken.None);

        Assert.False(veredito.Permitido);
        Assert.Contains("privado", veredito.Motivo);
    }

    [Fact]
    public async Task PermiteRedePrivadaQuandoAlvoLibera()
    {
        var veredito = await EscopoAlvo.ValidarAsync(
            new Uri("http://192.168.1.50/"), Regras("192.168.1.50", aPermitirPrivados: true), CancellationToken.None);

        Assert.True(veredito.Permitido);
    }

    [Fact]
    public async Task BloqueiaHostForaDaListaPermitida()
    {
        var veredito = await EscopoAlvo.ValidarAsync(
            new Uri("http://93.184.216.34/"), Regras("outrohost.exemplo.com"), CancellationToken.None);

        Assert.False(veredito.Permitido);
        Assert.Contains("fora do escopo", veredito.Motivo);
    }

    [Fact]
    public async Task PermiteSubdominioDoHostPermitido()
    {
        var regras = new RegrasEscopo(["exemplo.com"], false, 2_000_000, 5, false);
        var veredito = await EscopoAlvo.ValidarAsync(
            new Uri("http://api.exemplo.com/"), regras, CancellationToken.None);

        // api.exemplo.com não é IP, então cai na resolução DNS — se a rede do teste não resolver,
        // o teste não deve falhar por falta de internet: só a parte da lista de hosts é o alvo aqui.
        Assert.True(veredito.Permitido || veredito.Motivo!.Contains("DNS"));
    }

    [Theory]
    [InlineData("ftp")]
    [InlineData("file")]
    public async Task BloqueiaEsquemaNaoHttp(string aEsquema)
    {
        var veredito = await EscopoAlvo.ValidarAsync(
            new Uri($"{aEsquema}://127.0.0.1/arquivo"), Regras("127.0.0.1"), CancellationToken.None);

        Assert.False(veredito.Permitido);
        Assert.Contains("esquema", veredito.Motivo);
    }

    [Fact]
    public void HostDaUrl_ExtraiHostEmMinusculoIgnorandoPortaECaminho()
    {
        Assert.Equal("exemplo.com", EscopoAlvo.HostDaUrl("https://Exemplo.com:8443/painel"));
        Assert.Equal("localhost", EscopoAlvo.HostDaUrl("http://localhost:5189"));
        Assert.Null(EscopoAlvo.HostDaUrl(null));
        Assert.Null(EscopoAlvo.HostDaUrl(""));
    }
}
