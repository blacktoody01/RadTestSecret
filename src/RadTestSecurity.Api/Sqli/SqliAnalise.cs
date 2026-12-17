using System.Net;
using System.Text.RegularExpressions;

namespace RadTestSecurity.Api.Sqli;

/// <summary>Resposta de uma requisição do SQLi Lab, já lida.</summary>
public record RespostaHttp(int Status, string Corpo, int TempoMs);

/// <summary>
/// Regras de decisão do SQLi Lab. Toda conclusão é comparativa: o que conta é o que
/// o payload muda em relação à resposta de referência (valor inofensivo), nunca a resposta sozinha.
/// O eco do próprio payload na resposta (mensagem de validação, por exemplo) é sempre descontado.
/// </summary>
public static class SqliAnalise
{
    /// Mensagens que só aparecem quando o banco tentou executar SQL malformado.
    public static readonly string[] AssinaturasErroSql =
    [
        // SQL Server
        "unclosed quotation mark",
        "incorrect syntax near",
        "conversion failed when converting",
        "divide by zero error encountered",
        "invalid column name",
        "invalid object name",
        "must have an equal number of expressions",
        "microsoft ole db provider for sql server",
        "odbc sql server driver",
        "microsoft sql native client",
        "system.data.sqlclient.sqlexception",
        "microsoft.data.sqlclient.sqlexception",
        // MySQL / MariaDB
        "you have an error in your sql syntax",
        "the used select statements have a different number of columns",
        "xpath syntax error",
        "mysql_fetch",
        "mysqlexception",
        // PostgreSQL
        "unterminated quoted string",
        "syntax error at or near",
        "pg_query",
        "npgsql.postgresexception",
        // Oracle / outros
        "quoted string not properly terminated",
        "ora-01756",
        "ora-00933",
        "java.sql.sqlexception",
        "sqlite_error",
        "sqlite3::",
    ];

    /// Strings de versão que só o SGBD devolve (resultado de @@version / version()).
    private static readonly Regex VersaoSgbd = new(
        @"Microsoft SQL Server \d{4}|Microsoft SQL Azure|PostgreSQL \d+(\.\d+)? on |\d+\.\d+\.\d+-MariaDB",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex Ruido = new(
        @"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" +   // GUIDs (traceId etc.)
        @"|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?" + // datas/horas
        @"|\b\d{10,}\b" +                                                    // timestamps
        @"|00-[0-9a-f]{32}-[0-9a-f]{16}-0\d",                               // traceparent
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex Tokens = new(@"\w+", RegexOptions.Compiled);

    /// Corpo sem o eco do payload (cru, URL, JSON e HTML) e sem ruído que muda a cada requisição.
    public static string Normalizar(string aCorpo, params string[] aReflexos)
    {
        if (string.IsNullOrEmpty(aCorpo)) return string.Empty;
        var texto = aCorpo;
        foreach (var reflexo in aReflexos.Where(r => !string.IsNullOrEmpty(r)))
            foreach (var variante in Variantes(reflexo))
                texto = texto.Replace(variante, " ", StringComparison.OrdinalIgnoreCase);
        texto = Ruido.Replace(texto, " ");
        return Regex.Replace(texto, @"\s+", " ").Trim();
    }

    private static IEnumerable<string> Variantes(string aValor)
    {
        yield return aValor;
        yield return Uri.EscapeDataString(aValor);
        yield return WebUtility.UrlEncode(aValor);
        yield return WebUtility.HtmlEncode(aValor);
        yield return aValor.Replace("'", "&#39;").Replace("\"", "&quot;");
        // System.Text.Json escapa ' " < > & como \u00XX
        yield return aValor.Replace("\\", "\\\\").Replace("\"", "\\\"");
        yield return aValor.Replace("\\", "\\\\").Replace("'", "\\u0027").Replace("\"", "\\u0022")
                           .Replace("<", "\\u003C").Replace(">", "\\u003E").Replace("&", "\\u0026")
                           .Replace("+", "\\u002B");
    }

    /// Assinatura de erro SQL que aparece com o payload e não aparece na referência.
    public static string? ErroSqlNovo(string aCorpoPayload, string aCorpoReferencia, string aPayload)
    {
        var comPayload = Normalizar(aCorpoPayload, aPayload).ToLowerInvariant();
        var referencia = Normalizar(aCorpoReferencia).ToLowerInvariant();
        return AssinaturasErroSql.FirstOrDefault(a => comPayload.Contains(a) && !referencia.Contains(a));
    }

    /// Versão do SGBD que apareceu com o payload (UNION) e não estava na referência.
    public static string? VersaoSgbdNova(string aCorpoPayload, string aCorpoReferencia, string aPayload)
    {
        var m = VersaoSgbd.Match(Normalizar(aCorpoPayload, aPayload));
        if (!m.Success) return null;
        return VersaoSgbd.IsMatch(aCorpoReferencia) ? null : m.Value;
    }

    /// 0..1 — mínimo entre a semelhança de tamanho e a de vocabulário (Jaccard).
    public static double Similaridade(string a, string b)
    {
        if (a == b) return 1;
        if (a.Length == 0 || b.Length == 0) return 0;
        var tamanho = (double)Math.Min(a.Length, b.Length) / Math.Max(a.Length, b.Length);
        var ta = Tokens.Matches(a).Select(m => m.Value.ToLowerInvariant()).ToHashSet();
        var tb = Tokens.Matches(b).Select(m => m.Value.ToLowerInvariant()).ToHashSet();
        var uniao = ta.Count + tb.Count - ta.Intersect(tb).Count();
        var jaccard = uniao == 0 ? 1 : (double)ta.Intersect(tb).Count() / uniao;
        return Math.Min(tamanho, jaccard);
    }

    public static bool Parecidas(RespostaHttp a, RespostaHttp b, string aReflexoA = "", string aReflexoB = "") =>
        a.Status == b.Status &&
        Similaridade(Normalizar(a.Corpo, aReflexoA), Normalizar(b.Corpo, aReflexoB)) >= 0.95;

    /// <summary>
    /// Prova booleana: a condição verdadeira devolve sempre a mesma coisa (estável) e
    /// a condição falsa devolve outra coisa. Sem injeção, as duas viram só "um texto estranho"
    /// e a API responde igual (mesmo erro de validação ou mesma lista).
    /// </summary>
    public static bool DiferencaBooleana(
        RespostaHttp aVerdadeiro1, RespostaHttp aVerdadeiro2, RespostaHttp aFalso,
        string aPayloadVerdadeiro, string aPayloadFalso)
    {
        var estavel = Parecidas(aVerdadeiro1, aVerdadeiro2, aPayloadVerdadeiro, aPayloadVerdadeiro);
        if (!estavel) return false;
        // Respostas de bloqueio/erro de rota não provam nada
        if (aVerdadeiro1.Status is 401 or 403 or 404 or 405 or 429) return false;
        return !Parecidas(aVerdadeiro1, aFalso, aPayloadVerdadeiro, aPayloadFalso);
    }

    /// Atraso só conta se as duas tentativas demoraram o esperado a mais que a referência.
    public static bool AtrasoConfirmado(int aReferenciaMs, int aTentativa1Ms, int aTentativa2Ms, int aAtrasoMs = 3000)
    {
        var limite = aReferenciaMs + (int)(aAtrasoMs * 0.8);
        return aTentativa1Ms >= limite && aTentativa2Ms >= limite;
    }
}
