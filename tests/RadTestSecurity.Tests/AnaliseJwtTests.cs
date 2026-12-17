using System.Security.Cryptography;
using System.Text;
using RadTestSecurity.Api.Checks;

namespace RadTestSecurity.Tests;

public class AnaliseJwtTests
{
    private static string Base64Url(byte[] b) =>
        Convert.ToBase64String(b).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static string MontarHs256(string aSegredo, string aPayloadJson)
    {
        var header = Base64Url(Encoding.UTF8.GetBytes("""{"alg":"HS256","typ":"JWT"}"""));
        var payload = Base64Url(Encoding.UTF8.GetBytes(aPayloadJson));
        using var h = new HMACSHA256(Encoding.UTF8.GetBytes(aSegredo));
        var sig = Base64Url(h.ComputeHash(Encoding.UTF8.GetBytes(header + "." + payload)));
        return $"{header}.{payload}.{sig}";
    }

    [Fact]
    public void QuebrarSegredoHs256_acha_segredo_fraco()
    {
        var token = MontarHs256("secret", """{"sub":"1","iss":"PainelRelatorios"}""");
        var achado = AnaliseJwt.QuebrarSegredoHs256(token, AnaliseJwt.Dicionario);
        Assert.Equal("secret", achado);
    }

    [Fact]
    public void QuebrarSegredoHs256_nao_acha_segredo_forte()
    {
        var forte = Convert.ToBase64String(RandomNumberGenerator.GetBytes(48));
        var token = MontarHs256(forte, """{"sub":"1"}""");
        var achado = AnaliseJwt.QuebrarSegredoHs256(token, AnaliseJwt.Dicionario);
        Assert.Null(achado);
    }

    [Fact]
    public void QuebrarSegredoHs256_ignora_alg_none()
    {
        var header = Base64Url(Encoding.UTF8.GetBytes("""{"alg":"none","typ":"JWT"}"""));
        var payload = Base64Url(Encoding.UTF8.GetBytes("""{"sub":"attacker"}"""));
        var token = $"{header}.{payload}.";
        Assert.Null(AnaliseJwt.QuebrarSegredoHs256(token, AnaliseJwt.Dicionario));
    }

    [Fact]
    public void AlgEClaim_sao_lidos()
    {
        var token = MontarHs256("secret", """{"sub":"1","iss":"MeuApp"}""");
        Assert.Equal("HS256", AnaliseJwt.AlgDoToken(token));
        Assert.Equal("MeuApp", AnaliseJwt.LerClaim(token, "iss"));
    }

    [Fact]
    public void DerivadosDoAlvo_usa_nome_e_issuer()
    {
        var derivados = AnaliseJwt.DerivadosDoAlvo("Painel RAD", "PainelRelatorios").ToList();
        Assert.Contains("PainelRelatorios", derivados);
        Assert.Contains(derivados, d => d.Contains("PainelRAD", StringComparison.OrdinalIgnoreCase)
                                        || d.Contains("Painel RAD", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void QuebrarSegredoHs256_acha_derivado_do_issuer()
    {
        var token = MontarHs256("PainelRelatorios2025", """{"sub":"1","iss":"PainelRelatorios"}""");
        var candidatos = AnaliseJwt.DerivadosDoAlvo("Painel", "PainelRelatorios");
        Assert.Equal("PainelRelatorios2025", AnaliseJwt.QuebrarSegredoHs256(token, candidatos));
    }
}
