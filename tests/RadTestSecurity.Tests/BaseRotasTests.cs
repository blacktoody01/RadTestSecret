using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Tests;

public class BaseRotasTests
{
    [Theory]
    [InlineData("https://app.exemplo.com/login", "https://app.exemplo.com")]
    [InlineData("https://painel.exemplo.com/login?redirect=%2Fadmin", "https://painel.exemplo.com")]
    [InlineData("http://127.0.0.1:8081/login", "http://127.0.0.1:8081")]
    [InlineData("https://servicos.x.com/app/aguarde.html", "https://servicos.x.com/app")]
    [InlineData("https://x.com/sistema/Default.aspx", "https://x.com/sistema")]
    [InlineData("http://localhost:5189", "http://localhost:5189")]
    [InlineData("http://localhost:5189/", "http://localhost:5189")]
    [InlineData("https://x.com/minhaapi", "https://x.com/minhaapi")]        // diretório virtual fica
    [InlineData("https://x.com/minhaapi/#/tela", "https://x.com/minhaapi")]
    public void Base_das_rotas_tira_pagina_e_querystring(string aUrlBase, string aEsperado) =>
        Assert.Equal(aEsperado, Alvo.CalcularBaseRotas(aUrlBase));
}
