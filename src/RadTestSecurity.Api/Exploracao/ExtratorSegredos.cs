using System.Text.RegularExpressions;

namespace RadTestSecurity.Api.Exploracao;

/// <summary>
/// ValorBruto existe só para a cadeia PortaBanco cruzar host/porta: nunca sai em Evidencia, log ou DB.
/// </summary>
public record SegredoExtraido(
    string Chave,
    string ValorMascarado,
    string Tipo,
    [property: System.Text.Json.Serialization.JsonIgnore] string ValorBruto = "");

/// <summary>
/// Lê um arquivo de configuração vazado (.env, appsettings, web.config, yaml, json)
/// e classifica o que cada segredo destrava. O valor nunca sai inteiro: só o prefixo e o tamanho.
/// </summary>
public static partial class ExtratorSegredos
{
    [GeneratedRegex(@"(?im)^\s*(?:export\s+)?([A-Za-z_][\w.\-]*)\s*[=:]\s*[""']?([^""'\r\n]+)[""']?\s*$")]
    private static partial Regex ParChaveValor();

    [GeneratedRegex(@"""([A-Za-z_][\w.\-]*)""\s*:\s*""([^""]{3,})""")]
    private static partial Regex ParJson();

    [GeneratedRegex(@"<add\s+key=""([^""]+)""\s+value=""([^""]+)""", RegexOptions.IgnoreCase)]
    private static partial Regex ParXml();

    private static readonly (string Trecho, string Tipo)[] _tipos =
    [
        ("jwt", "JwtSecret"), ("signingkey", "JwtSecret"), ("signing_key", "JwtSecret"),
        ("token_secret", "JwtSecret"), ("auth_secret", "JwtSecret"),
        ("connectionstring", "Banco"), ("connection", "Banco"), ("datasource", "Banco"),
        ("database_url", "Banco"), ("db_", "Banco"), ("db", "Banco"), ("mssql", "Banco"), ("postgres", "Banco"),
        ("smtp", "Smtp"), ("mail_", "Smtp"), ("sendgrid", "Smtp"),
        ("password", "Credencial"), ("senha", "Credencial"), ("pwd", "Credencial"),
        ("aws_", "Storage"), ("s3", "Storage"), ("bucket", "Storage"),
        ("azure", "Storage"), ("blob", "Storage"), ("storage", "Storage"),
        ("api_key", "ApiKey"), ("apikey", "ApiKey"), ("api-key", "ApiKey"), ("x-api-key", "ApiKey"),
    ];

    public static string Classificar(string aChave)
    {
        var baixa = aChave.ToLowerInvariant();
        foreach (var (trecho, tipo) in _tipos)
            if (baixa.Contains(trecho)) return tipo;
        return "Outro";
    }

    public static string Mascarar(string aValor) =>
        aValor.Length <= 6 ? new string('*', aValor.Length) : $"{aValor[..4]}*** ({aValor.Length} caracteres)";

    /// <summary>Pares encontrados no conteúdo, já classificados e mascarados.</summary>
    public static List<SegredoExtraido> Extrair(string aConteudo)
    {
        var vistos = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var saida = new List<SegredoExtraido>();

        void Considerar(string chave, string valor)
        {
            valor = valor.Trim();
            if (valor.Length < 4) return;
            if (valor.StartsWith("${") || valor.Equals("null", StringComparison.OrdinalIgnoreCase)) return;
            if (!vistos.Add(chave)) return;
            saida.Add(new SegredoExtraido(chave, Mascarar(valor), Classificar(chave), valor));
        }

        foreach (Match m in ParJson().Matches(aConteudo)) Considerar(m.Groups[1].Value, m.Groups[2].Value);
        foreach (Match m in ParXml().Matches(aConteudo)) Considerar(m.Groups[1].Value, m.Groups[2].Value);
        foreach (Match m in ParChaveValor().Matches(aConteudo)) Considerar(m.Groups[1].Value, m.Groups[2].Value);

        return saida.Take(60).ToList();
    }

    /// <summary>Extrai host/banco de uma connection string, para cruzar com as portas do recon.</summary>
    public static (string? Host, int? Porta)? AlvoDoBanco(IEnumerable<SegredoExtraido> aSegredos)
    {
        foreach (var s in aSegredos.Where(s => s.Tipo == "Banco"))
        {
            var m = Regex.Match(s.ValorBruto, @"(?:server|host|data source)\s*=\s*([^;\s]+)", RegexOptions.IgnoreCase);
            if (!m.Success) continue;
            var partes = m.Groups[1].Value.Split(',');
            var porta = partes.Length > 1 && int.TryParse(partes[1], out var p) ? p : (int?)null;
            return (partes[0], porta);
        }
        return null;
    }
}
