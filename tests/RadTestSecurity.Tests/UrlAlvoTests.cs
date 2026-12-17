using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Tests;

public class UrlAlvoTests
{
    [Theory]
    // O caso real: a URL trazia a página de login e um ?redirect — os testes caíam dentro do parâmetro
    [InlineData("https://painel.exemplo.com/login?redirect=%2Fadmin", "https://painel.exemplo.com")]
    [InlineData("https://painel.exemplo.com/login", "https://painel.exemplo.com")]
    [InlineData("https://host/entrar/", "https://host")]
    [InlineData("https://host/auth/login", "https://host")]
    // Query e fragmento sempre saem
    [InlineData("https://host/?x=1#top", "https://host")]
    [InlineData("https://host/app?y=2", "https://host/app")]
    // Barra final some; porta e caminho comum ficam
    [InlineData("http://127.0.0.1:8081/", "http://127.0.0.1:8081")]
    [InlineData("https://host/api/v1", "https://host/api/v1")]
    // Já limpo: não muda
    [InlineData("http://localhost:5189", "http://localhost:5189")]
    // Sem esquema: só apara a barra, não inventa host
    [InlineData("localhost:8080/", "localhost:8080")]
    [InlineData("", "")]
    public void Normaliza_para_o_endereco_do_servidor(string aEntrada, string aEsperado)
    {
        Assert.Equal(aEsperado, UrlAlvo.Normalizar(aEntrada));
    }

    [Fact]
    public void Nao_remove_login_no_meio_do_caminho()
    {
        // "login" como parte de um caminho maior não é a página de entrada: fica
        Assert.Equal("https://host/login/config", UrlAlvo.Normalizar("https://host/login/config"));
    }
}
