using RadTestSecurity.Api.Workers;

namespace RadTestSecurity.Tests;

public class ValidacaoEstaticosTests
{
    [Theory]
    [InlineData("/manifest.webmanifest")]
    [InlineData("/favicon.ico")]
    [InlineData("/robots.txt")]
    [InlineData("/sitemap.xml")]
    [InlineData("/logo.png")]
    [InlineData("/assets/app-7d0c.js")]
    [InlineData("/styles.css")]
    [InlineData("/.well-known/security.txt")]
    [InlineData("/manifest.webmanifest?v=2")]
    public void Arquivo_estatico_e_ignorado(string caminho)
        => Assert.True(ValidacaoJobWorker.EhArquivoEstatico(caminho));

    [Theory]
    [InlineData("/api/admin/apps")]
    [InlineData("/api/admin/clientes")]
    [InlineData("/api/auth/login")]
    [InlineData("/api/admin/seguranca/overview")]
    [InlineData("/")]
    public void Rota_de_api_nao_e_estatica(string caminho)
        => Assert.False(ValidacaoJobWorker.EhArquivoEstatico(caminho));
}
