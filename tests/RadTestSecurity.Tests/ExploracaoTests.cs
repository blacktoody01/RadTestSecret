using RadTestSecurity.Api.Exploracao;

namespace RadTestSecurity.Tests;

public class ExploracaoTests
{
    [Theory]
    [InlineData("ConnectionStrings__Default", "Banco")]
    [InlineData("JwtSettings__SecretKey", "JwtSecret")]
    [InlineData("SMTP_PASSWORD", "Smtp")]
    [InlineData("AWS_SECRET_ACCESS_KEY", "Storage")]
    [InlineData("X-Api-Key", "ApiKey")]
    [InlineData("NOME_APP", "Outro")]
    public void ClassificaTipoDeSegredo(string aChave, string aEsperado) =>
        Assert.Equal(aEsperado, ExtratorSegredos.Classificar(aChave));

    [Fact]
    public void MascaraNaoVazaValorInteiro()
    {
        var mascarado = ExtratorSegredos.Mascarar("SuperSegredo123");
        Assert.StartsWith("Supe", mascarado);
        Assert.Contains("15 caracteres", mascarado);
        Assert.DoesNotContain("Segredo", mascarado);
    }

    [Fact]
    public void ExtraiEnvEJsonEMascara()
    {
        const string conteudo = """
            # comentario
            DB_CONNECTION=Server=db.interno;Database=app;User Id=sa;Password=abc123
            JwtSettings__SecretKey=chave-super-secreta-de-teste-1234
            {"ApiKey": "sk_live_abcdefghij"}
            """;
        var extraidos = ExtratorSegredos.Extrair(conteudo);

        Assert.Contains(extraidos, e => e.Tipo == "Banco");
        Assert.Contains(extraidos, e => e.Tipo == "JwtSecret");
        Assert.Contains(extraidos, e => e.Tipo == "ApiKey");
        Assert.All(extraidos, e => Assert.Contains("***", e.ValorMascarado));
        Assert.DoesNotContain(extraidos, e => e.ValorMascarado.Contains("super-secreta-de-teste"));
    }

    [Fact]
    public void IgnoraInterpolacaoERepetidos()
    {
        var extraidos = ExtratorSegredos.Extrair("A=${A}\nB=valor-repetido-aqui\nB=valor-repetido-aqui");
        Assert.DoesNotContain(extraidos, e => e.Chave == "A");
        Assert.Single(extraidos, e => e.Chave == "B");
    }

    [Fact]
    public void ExtraiHostEPortaDaConnectionString()
    {
        var segredos = ExtratorSegredos.Extrair("DB=Server=10.0.0.5,1433;Database=x;Password=abc12345");
        var alvo = ExtratorSegredos.AlvoDoBanco(segredos);
        Assert.NotNull(alvo);
        Assert.Equal("10.0.0.5", alvo!.Value.Host);
        Assert.Equal(1433, alvo.Value.Porta);
    }

    [Fact]
    public void ForjaTokenComTresPartesEAssinaturaVerificavel()
    {
        var token = ForjadorJwt.Forjar("segredo-de-teste");
        Assert.Equal(3, token.Split('.').Length);

        var partes = token.Split('.');
        using var hmac = new System.Security.Cryptography.HMACSHA256(
            System.Text.Encoding.UTF8.GetBytes("segredo-de-teste"));
        var esperado = Convert.ToBase64String(
            hmac.ComputeHash(System.Text.Encoding.UTF8.GetBytes($"{partes[0]}.{partes[1]}")))
            .TrimEnd('=').Replace('+', '-').Replace('/', '_');

        Assert.Equal(esperado, partes[2]);
    }
}
