using System.Text.RegularExpressions;

namespace RadTestSecurity.Api.Services;

/// <summary>
/// Confirma que o conteúdo é do tipo esperado. Status 200 com index.html não é .env.
/// </summary>
public static partial class AssinaturaConteudo
{
    [GeneratedRegex(@"^\s*[A-Z0-9_]{2,}\s*=", RegexOptions.Multiline)] private static partial Regex Env();
    [GeneratedRegex(@"\b(CREATE|INSERT\s+INTO|DROP|ALTER)\b", RegexOptions.IgnoreCase)] private static partial Regex Sql();
    [GeneratedRegex(@"^ref:\s+refs/")] private static partial Regex GitHead();

    public static bool EhZip(ReadOnlySpan<byte> aCorpo) =>
        aCorpo.Length >= 4 && aCorpo[0] == 0x50 && aCorpo[1] == 0x4B
        && (aCorpo[2] == 0x03 || aCorpo[2] == 0x05);

    public static bool EhEnv(string aTexto) => Env().Matches(aTexto).Count >= 2;
    public static bool EhSql(string aTexto) => Sql().Matches(aTexto).Count >= 1;
    public static bool EhGitHead(string aTexto) => GitHead().IsMatch(aTexto);

    /// <summary>Confere a assinatura do tipo esperado. Tipo desconhecido devolve true.</summary>
    public static bool Confere(string aTipo, byte[] aCorpo, string aTexto) => aTipo switch
    {
        "zip" => EhZip(aCorpo),
        "sql" => EhSql(aTexto),
        "env" => EhEnv(aTexto),
        "githead" => EhGitHead(aTexto),
        _ => true
    };
}
