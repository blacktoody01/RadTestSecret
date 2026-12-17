using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Tests;

public class SecretMaskerTests
{
    [Fact]
    public void MascaraChaveAws()
    {
        var saida = SecretMasker.Mascarar("key=AKIAABCDEFGHIJKLMNOP");
        Assert.DoesNotContain("AKIAABCDEFGHIJKLMNOP", saida);
        Assert.Contains("[AWS_KEY:", saida);
    }

    [Fact]
    public void MascaraJwt()
    {
        var jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcDEF123456";
        var saida = SecretMasker.Mascarar($"Authorization: Bearer {jwt}");
        Assert.DoesNotContain(jwt, saida);
    }

    [Fact]
    public void MascaraCampoSenha()
    {
        var saida = SecretMasker.Mascarar("""{"usuario":"admin","senha":"SuperSecreta123"}""");
        Assert.DoesNotContain("SuperSecreta123", saida);
    }

    [Fact]
    public void MascaraConnectionString()
    {
        var saida = SecretMasker.Mascarar("Server=db;Database=X;Password=minhaSenha123;");
        Assert.DoesNotContain("minhaSenha123", saida);
    }

    [Fact]
    public void TextoSemSegredoPassaIntacto()
    {
        const string texto = "GET /api/alvos retornou 200 OK em 45ms";
        Assert.Equal(texto, SecretMasker.Mascarar(texto));
    }

    [Fact]
    public void TextoNuloOuVazioNaoQuebra()
    {
        Assert.Equal("", SecretMasker.Mascarar(null));
        Assert.Equal("", SecretMasker.Mascarar(""));
    }
}

public class AchadoFingerprintTests
{
    [Fact]
    public void MesmaRotaComIdDiferenteGeraFingerprintIgual()
    {
        var f1 = AchadoFingerprint.Calcular("SQLI-001", "GET", "/pedido/123/itens", null);
        var f2 = AchadoFingerprint.Calcular("SQLI-001", "GET", "/pedido/456/itens", null);
        Assert.Equal(f1, f2);
    }

    [Fact]
    public void MesmaRotaComGuidDiferenteGeraFingerprintIgual()
    {
        var f1 = AchadoFingerprint.Calcular("IDOR-001", "GET", "/usuario/3fa85f64-5717-4562-b3fc-2c963f66afa6", null);
        var f2 = AchadoFingerprint.Calcular("IDOR-001", "GET", "/usuario/7c9e6679-7425-40de-944b-e07fc1f90ae7", null);
        Assert.Equal(f1, f2);
    }

    [Fact]
    public void RegraDiferenteGeraFingerprintDiferente()
    {
        var f1 = AchadoFingerprint.Calcular("SQLI-001", "GET", "/busca", null);
        var f2 = AchadoFingerprint.Calcular("XSS-001", "GET", "/busca", null);
        Assert.NotEqual(f1, f2);
    }

    [Fact]
    public void MetodoHttpDiferenteGeraFingerprintDiferente()
    {
        var f1 = AchadoFingerprint.Calcular("CSRF-001", "GET", "/conta", null);
        var f2 = AchadoFingerprint.Calcular("CSRF-001", "POST", "/conta", null);
        Assert.NotEqual(f1, f2);
    }

    [Fact]
    public void ParametroDiferenteGeraFingerprintDiferente()
    {
        var f1 = AchadoFingerprint.Calcular("SQLI-001", "GET", "/busca", "nome");
        var f2 = AchadoFingerprint.Calcular("SQLI-001", "GET", "/busca", "email");
        Assert.NotEqual(f1, f2);
    }
}
