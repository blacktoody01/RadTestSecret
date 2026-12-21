using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace RadTestSecurity.Api.Services;

/// <summary>
/// Remove o que muda a cada requisição (guid, data, nonce, contador) para que
/// duas respostas do mesmo recurso produzam o mesmo hash. Sem isso, baseline
/// nunca casa e todo soft-404 passa como achado.
/// </summary>
public static partial class NormalizadorCorpo
{
    [GeneratedRegex(@"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", RegexOptions.IgnoreCase)]
    private static partial Regex Guid();
    [GeneratedRegex(@"\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})?)?")]
    private static partial Regex DataIso();
    [GeneratedRegex(@"\b\d{10,}\b")]
    private static partial Regex NumeroLongo();
    [GeneratedRegex(@"[0-9a-f]{16,}", RegexOptions.IgnoreCase)]
    private static partial Regex HexLongo();
    [GeneratedRegex(@"\s+")]
    private static partial Regex Espaco();

    public static string Normalizar(string aCorpo)
    {
        if (string.IsNullOrEmpty(aCorpo)) return string.Empty;
        var t = Guid().Replace(aCorpo, "<guid>");
        t = DataIso().Replace(t, "<data>");
        t = HexLongo().Replace(t, "<hex>");
        t = NumeroLongo().Replace(t, "<num>");
        return Espaco().Replace(t, " ").Trim().ToLowerInvariant();
    }

    public static string Hash(string aCorpo) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Normalizar(aCorpo)))).ToLowerInvariant();
}
