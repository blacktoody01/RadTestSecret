using System.Security.Cryptography;
using System.Text;

namespace RadTestSecurity.Api.Checks;

/// <summary>
/// Análise de JWT para teste de segurança: decodifica e tenta quebrar o segredo HS256/384/512
/// por dicionário (offline — não toca no alvo). Tudo puro/estático, para dar para testar.
/// Um segredo fraco é crítico: o atacante forja qualquer token (inclusive de admin).
/// </summary>
public static class AnaliseJwt
{
    /// <summary>Segredos fracos comuns em exemplos, tutoriais e cópias de "appsettings de exemplo".</summary>
    public static readonly string[] Dicionario =
    [
        "secret", "Secret", "SECRET", "changeme", "ChangeMe", "change-me", "changethis", "mudar",
        "password", "Password", "senha", "Senha", "segredo", "Segredo",
        "123456", "12345678", "1234567890", "0123456789", "abc123", "admin", "Admin", "root",
        "test", "teste", "Teste", "dev", "development", "demo",
        "jwt", "jwtsecret", "JwtSecret", "jwt_secret", "JWT_SECRET", "your_jwt_secret",
        "secretkey", "SecretKey", "secret_key", "SECRET_KEY", "mysecret", "mysecretkey", "MySuperSecretKey",
        "supersecret", "SuperSecret", "supersecretkey", "your-256-bit-secret", "your-secret-key",
        "key", "chave", "chavesecreta", "chave-secreta", "minhachave", "minhachavesecreta",
        "token", "tokensecret", "P@ssw0rd", "Pa$$w0rd", "Password123", "Passw0rd!",
        "qwerty", "letmein", "welcome", "default", "none", "null", "secretsecretsecret",
    ];

    /// <summary>Cabeçalho decodificado (JSON) ou null se o token não for um JWT válido.</summary>
    public static string? DecodificarHeader(string? aToken) => DecodificarParte(aToken, 0);

    /// <summary>Payload decodificado (JSON) ou null.</summary>
    public static string? DecodificarPayload(string? aToken) => DecodificarParte(aToken, 1);

    /// <summary>Algoritmo declarado no header (ex.: HS256), em maiúsculas, ou null.</summary>
    public static string? AlgDoToken(string? aToken)
    {
        var header = DecodificarHeader(aToken);
        if (header == null) return null;
        var m = System.Text.RegularExpressions.Regex.Match(header, "\"alg\"\\s*:\\s*\"([^\"]+)\"",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase);
        return m.Success ? m.Groups[1].Value.ToUpperInvariant() : null;
    }

    /// <summary>Lê um claim string do payload (ex.: "iss"); null se não existir.</summary>
    public static string? LerClaim(string? aToken, string aClaim)
    {
        var payload = DecodificarPayload(aToken);
        if (payload == null) return null;
        var m = System.Text.RegularExpressions.Regex.Match(payload,
            "\"" + System.Text.RegularExpressions.Regex.Escape(aClaim) + "\"\\s*:\\s*\"([^\"]*)\"");
        return m.Success ? m.Groups[1].Value : null;
    }

    /// <summary>
    /// Tenta quebrar o segredo de um JWT HS256/384/512 testando cada candidato (offline).
    /// Retorna o segredo que valida a assinatura, ou null se nenhum serviu.
    /// </summary>
    public static string? QuebrarSegredoHs256(string? aToken, IEnumerable<string> aCandidatos)
    {
        if (string.IsNullOrWhiteSpace(aToken)) return null;
        var partes = aToken.Split('.');
        if (partes.Length != 3 || partes[2].Length == 0) return null;

        var alg = AlgDoToken(aToken);
        if (alg is not ("HS256" or "HS384" or "HS512")) return null;

        var entrada = Encoding.UTF8.GetBytes(partes[0] + "." + partes[1]);
        var assinaturaReal = partes[2];

        foreach (var candidato in aCandidatos)
        {
            if (candidato == null) continue;
            var chave = Encoding.UTF8.GetBytes(candidato);
            var assinatura = Base64UrlEncode(CalcularHmac(alg, chave, entrada));
            if (CryptographicOperations.FixedTimeEquals(
                    Encoding.ASCII.GetBytes(assinatura), Encoding.ASCII.GetBytes(assinaturaReal)))
                return candidato;
        }
        return null;
    }

    /// <summary>Candidatos derivados do próprio alvo (nome, issuer do token, apps da casa).</summary>
    public static IEnumerable<string> DerivadosDoAlvo(string? aNomeAlvo, string? aIssuer)
    {
        var bases = new List<string>();
        void AddBase(string? s)
        {
            if (string.IsNullOrWhiteSpace(s)) return;
            bases.Add(s.Trim());
            bases.Add(new string(s.Where(char.IsLetterOrDigit).ToArray()));
        }
        AddBase(aNomeAlvo);
        AddBase(aIssuer);
        foreach (var fixo in new[] { "RadFrota", "radfrota", "RadInfo", "radinfo", "Radinfo", "PainelRelatorios", "painelrelatorios" })
            AddBase(fixo);

        var sufixos = new[] { "", "2024", "2025", "@2024", "@2025", "123", "!", "@123", "Secret", "secret" };
        var vistos = new HashSet<string>(StringComparer.Ordinal);
        foreach (var b in bases.Where(b => b.Length > 0))
            foreach (var s in sufixos)
            {
                var c = b + s;
                if (vistos.Add(c)) yield return c;
                var lower = b.ToLowerInvariant() + s;
                if (vistos.Add(lower)) yield return lower;
            }
    }

    // ── internos ──────────────────────────────────────────────

    private static string? DecodificarParte(string? aToken, int aIndice)
    {
        if (string.IsNullOrWhiteSpace(aToken)) return null;
        var partes = aToken.Split('.');
        if (partes.Length < aIndice + 1 || partes[aIndice].Length == 0) return null;
        try { return Encoding.UTF8.GetString(Base64UrlDecode(partes[aIndice])); }
        catch { return null; }
    }

    private static byte[] CalcularHmac(string aAlg, byte[] aChave, byte[] aEntrada)
    {
        using HMAC h = aAlg switch
        {
            "HS384" => new HMACSHA384(aChave),
            "HS512" => new HMACSHA512(aChave),
            _ => new HMACSHA256(aChave),
        };
        return h.ComputeHash(aEntrada);
    }

    private static string Base64UrlEncode(byte[] aBytes) =>
        Convert.ToBase64String(aBytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    private static byte[] Base64UrlDecode(string aTexto)
    {
        var s = aTexto.Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }
        return Convert.FromBase64String(s);
    }
}
