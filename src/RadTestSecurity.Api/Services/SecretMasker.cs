using System.Text.RegularExpressions;

namespace RadTestSecurity.Api.Services;

/// <summary>
/// Mascara segredo antes de qualquer coisa ir pra Evidencia (fase 7) — a evidência prova que
/// o achado existe, não precisa do segredo inteiro pra isso. Fase 11 pede isto centralizado;
/// nasce aqui porque a cadeia de evidência da fase 7 já precisa disso pra não virar o próprio
/// vazamento que o achado está denunciando.
/// </summary>
public static partial class SecretMasker
{
    private static readonly (Regex Padrao, string Rotulo)[] _padroes =
    [
        (AwsKeyRegex(),      "AWS_KEY"),
        (JwtRegex(),         "JWT"),
        (BearerRegex(),      "BEARER"),
        (SenhaCampoRegex(),  "SENHA"),
        (ApiKeyCampoRegex(), "API_KEY"),
        (ConnStringRegex(),  "CONN_STRING"),
    ];

    public static string Mascarar(string? aTexto)
    {
        if (string.IsNullOrEmpty(aTexto)) return aTexto ?? "";
        var resultado = aTexto;
        foreach (var (padrao, rotulo) in _padroes)
            resultado = padrao.Replace(resultado, m => MascararPreservandoBordas(m.Value, rotulo));
        return resultado;
    }

    /// <summary>Mantém os 2 primeiros/últimos caracteres do valor real — dá pra reconhecer sem vazar.</summary>
    private static string MascararPreservandoBordas(string aValor, string aRotulo)
    {
        if (aValor.Length <= 8) return $"[{aRotulo}:***]";
        return $"[{aRotulo}:{aValor[..2]}***{aValor[^2..]}]";
    }

    [GeneratedRegex(@"AKIA[0-9A-Z]{16}")]
    private static partial Regex AwsKeyRegex();

    [GeneratedRegex(@"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+")]
    private static partial Regex JwtRegex();

    [GeneratedRegex(@"Bearer\s+[A-Za-z0-9\-_.=]+", RegexOptions.IgnoreCase)]
    private static partial Regex BearerRegex();

    [GeneratedRegex(@"(?i)(""?senha""?|""?password""?)\s*[:=]\s*""?[^""\s,}]+""?")]
    private static partial Regex SenhaCampoRegex();

    [GeneratedRegex(@"(?i)(""?api[_-]?key""?|""?apikey""?)\s*[:=]\s*""?[^""\s,}]+""?")]
    private static partial Regex ApiKeyCampoRegex();

    [GeneratedRegex(@"(?i)(Server|Data Source)\s*=\s*[^;]+;.*?(Password|Pwd)\s*=\s*[^;]+;?")]
    private static partial Regex ConnStringRegex();
}
