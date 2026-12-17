using System.Text.RegularExpressions;

namespace RadTestSecurity.Api.Arquivos;

/// <summary>
/// Regra de ouro do módulo: o segredo encontrado NUNCA é gravado.
/// Tudo que vai para o banco ou para a tela passa por aqui.
/// </summary>
public static class Mascara
{
    private static readonly Regex _placeholder = new(
        @"^(\$\{.*\}|\$\(.*\)|\{\{.*\}\}|<.*>|%.*%|#\{.*\}|x{3,}|\*{3,}|\.{3,}|-+|" +
        @"changeme|change_me|change-me|trocar|alterar|password|senha|secret|segredo|token|" +
        @"your[_\- ]?.*|sua[_\- ]?.*|seu[_\- ]?.*|todo|tbd|null|none|undefined|empty|vazio|" +
        @"example.*|exemplo.*|sample.*|dummy.*|fake.*|test|teste|placeholder|string)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>"RAD-RadTestSecurity-JWT..." → "RAD*** (56 caracteres)".</summary>
    public static string Ocultar(string aValor)
    {
        var valor = aValor.Trim();
        if (valor.Length <= 8) return "***";
        return $"{valor[..3]}*** ({valor.Length} caracteres)";
    }

    /// <summary>Valores de exemplo ("changeme", "${DB_PASS}", "&lt;sua-senha&gt;"...) não são segredos reais.</summary>
    public static bool EhPlaceholder(string aValor) =>
        _placeholder.IsMatch(aValor.Trim().Trim('"', '\''));

    /// <summary>
    /// Trecho em volta do achado, com o segredo trocado pela máscara.
    /// Útil para arquivos minificados, onde a "linha" tem megabytes.
    /// </summary>
    public static string Trecho(string aTexto, int aInicio, int aTamanho, string? aSegredo)
    {
        var ini = Math.Max(0, aInicio - 60);
        var fim = Math.Min(aTexto.Length, aInicio + aTamanho + 60);
        var corte = aTexto[ini..fim];
        if (!string.IsNullOrEmpty(aSegredo))
            corte = corte.Replace(aSegredo, Ocultar(aSegredo));
        corte = Regex.Replace(corte, @"\s+", " ").Trim();
        return (ini > 0 ? "…" : "") + corte + (fim < aTexto.Length ? "…" : "");
    }

    public static string Truncar(string? aTexto, int aMax) =>
        string.IsNullOrEmpty(aTexto) || aTexto.Length <= aMax ? aTexto ?? "" : aTexto[..aMax] + "…";
}
