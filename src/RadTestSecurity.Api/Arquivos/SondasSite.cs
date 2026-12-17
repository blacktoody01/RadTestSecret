using System.Text;
using System.Text.RegularExpressions;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Arquivos;

public record RespostaSonda(int Status, string? ContentType, byte[] Corpo)
{
    public string Texto { get; } = Encoding.UTF8.GetString(Corpo);
    public bool Ok => Status is >= 200 and < 300 && Corpo.Length > 0;
    public bool PareceHtml =>
        (ContentType?.Contains("html", StringComparison.OrdinalIgnoreCase) ?? false)
        || Texto.TrimStart().StartsWith("<!doctype html", StringComparison.OrdinalIgnoreCase)
        || Texto.TrimStart().StartsWith("<html", StringComparison.OrdinalIgnoreCase);
}

/// <summary>Um arquivo que nunca deveria responder publicamente.</summary>
/// <param name="AceitaHtml">true para páginas (listagem de diretório, elmah...). false = resposta HTML é descartada.</param>
public record Sonda(
    string Caminho,
    string Codigo,
    string Titulo,
    string Severidade,
    Func<RespostaSonda, bool> Validar,
    string PorQue,
    string ComoCorrigir,
    bool AceitaHtml = false);

public static class SondasSite
{
    private static readonly Regex _linhaEnv = new(@"(?m)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", RegexOptions.Compiled);
    private static readonly Regex _listagem = new(@"(?i)<title>\s*Index of /|\[To Parent Directory\]|<title>\s*Directory Listing", RegexOptions.Compiled);

    private static bool Env(RespostaSonda r) => _linhaEnv.IsMatch(r.Texto);
    private static bool GitHead(RespostaSonda r) => r.Texto.StartsWith("ref: ") || Regex.IsMatch(r.Texto.Trim(), "^[0-9a-f]{40}$");
    private static bool GitConfig(RespostaSonda r) => r.Texto.Contains("[core]");
    private static bool JsonObjeto(RespostaSonda r) => r.Texto.TrimStart().StartsWith('{') && r.Texto.Contains('"');
    private static bool XmlConfig(RespostaSonda r) => r.Texto.Contains("<configuration", StringComparison.OrdinalIgnoreCase);
    private static bool Zip(RespostaSonda r) => r.Corpo.Length > 4 && r.Corpo[0] == 'P' && r.Corpo[1] == 'K';
    private static bool Sql(RespostaSonda r) => Regex.IsMatch(r.Texto, @"(?i)\b(CREATE\s+TABLE|INSERT\s+INTO|DROP\s+TABLE)\b");
    private static bool ChavePrivada(RespostaSonda r) => r.Texto.Contains("PRIVATE KEY-----");
    private static bool Listagem(RespostaSonda r) => _listagem.IsMatch(r.Texto);

    private const string PorQueConfig =
        "Arquivos de configuração costumam ter string de conexão, chaves de JWT e URLs internas. Se o servidor entrega o arquivo, qualquer pessoa baixa.";
    private const string CorrigirIis =
        "No IIS: em 'Filtragem de Solicitações' bloqueie a extensão/arquivo (ou <requestFiltering> no web.config) e, principalmente, " +
        "não publique o arquivo: ele não deveria estar na pasta do site. Troque as senhas que estavam dentro.";

    public static readonly IReadOnlyList<Sonda> Sondas =
    [
        // ─── .env ─────────────────────────────────────────────
        .. new[] { "/.env", "/.env.local", "/.env.production", "/.env.prod", "/.env.development", "/.env.backup", "/.env.bak", "/api/.env", "/app/.env" }
            .Select(p => new Sonda(p, "SITE-ENV", $"Arquivo {p} acessível pelo navegador", "Critical", Env,
                "O .env tem as senhas e chaves da aplicação. Exposto no site, é entregar a chave do cofre.",
                "Tire o .env da pasta publicada (ele nunca deve ir no pacote) e troque todas as senhas que estavam nele. " + CorrigirIis)),

        // ─── Controle de versão ───────────────────────────────
        new("/.git/HEAD", "SITE-GIT", "Pasta .git acessível pelo navegador", "Critical", GitHead,
            "Com a pasta .git exposta, ferramentas automáticas baixam o repositório inteiro: todo o código e todo o histórico, inclusive senhas já 'apagadas'.",
            "Não publique a pasta .git (publique a saída do build, não o clone do repositório) e bloqueie '/.git' no servidor."),
        new("/.git/config", "SITE-GIT", "Configuração do git acessível pelo navegador", "Critical", GitConfig,
            "Mostra o endereço do repositório (às vezes com usuário/token) e confirma que a pasta .git inteira está exposta.",
            "Não publique a pasta .git e bloqueie '/.git' no servidor. Se a URL do remote tinha token, revogue o token."),
        new("/.svn/entries", "SITE-SVN", "Pasta .svn acessível pelo navegador", "High", r => !r.PareceHtml && r.Texto.Length > 0,
            "Igual ao .git: permite reconstruir o código-fonte.", "Não publique a pasta .svn e bloqueie '/.svn' no servidor."),

        // ─── Configuração .NET ────────────────────────────────
        .. new[] { "/appsettings.json", "/appsettings.Development.json", "/appsettings.Production.json", "/appsettings.Database.json" }
            .Select(p => new Sonda(p, "SITE-APPSETTINGS", $"{p[1..]} acessível pelo navegador", "High", JsonObjeto, PorQueConfig, CorrigirIis)),
        .. new[] { "/web.config", "/web.config.bak", "/web.config.old", "/Web.config.txt" }
            .Select(p => new Sonda(p, "SITE-WEBCONFIG", $"{p[1..]} acessível pelo navegador", "High", XmlConfig, PorQueConfig, CorrigirIis)),

        // ─── Backups e dumps ──────────────────────────────────
        .. new[] { "/backup.zip", "/site.zip", "/www.zip", "/publish.zip", "/wwwroot.zip", "/deploy.zip" }
            .Select(p => new Sonda(p, "SITE-BACKUP", $"Backup {p[1..]} disponível para download", "High", Zip,
                "Um .zip do site dentro da pasta publicada entrega código e configs para quem adivinhar o nome.",
                "Apague o arquivo da pasta do site. Backups ficam fora da pasta publicada.")),
        .. new[] { "/backup.sql", "/dump.sql", "/database.sql", "/db.sql", "/banco.sql" }
            .Select(p => new Sonda(p, "SITE-DUMP", $"Dump de banco {p[1..]} disponível para download", "Critical", Sql,
                "Dump de banco exposto é vazamento de dados de clientes (LGPD), além de revelar a estrutura do banco.",
                "Apague o arquivo da pasta do site e verifique nos logs do IIS se alguém já baixou.")),

        // ─── Chaves e credenciais ─────────────────────────────
        .. new[] { "/id_rsa", "/.ssh/id_rsa", "/server.key", "/private.key" }
            .Select(p => new Sonda(p, "SITE-CHAVE", $"Chave privada {p[1..]} disponível para download", "Critical", ChavePrivada,
                "Chave privada exposta permite se passar pelo servidor ou entrar em outros servidores.",
                "Apague o arquivo, gere uma chave nova e revogue a antiga.")),
        new("/.npmrc", "SITE-NPMRC", ".npmrc acessível pelo navegador", "High", r => r.Texto.Contains("registry") || r.Texto.Contains("_auth"),
            "O .npmrc pode ter token do registro npm.", "Não publique o .npmrc; se tinha token, revogue."),
        new("/.htpasswd", "SITE-HTPASSWD", ".htpasswd acessível pelo navegador", "High", r => Regex.IsMatch(r.Texto, @"(?m)^[^:\s]+:\$"),
            "Contém usuários e hashes de senha que podem ser quebrados offline.", "Mova o arquivo para fora da pasta publicada e troque as senhas."),

        // ─── Infra e ferramentas de dev ───────────────────────
        new("/docker-compose.yml", "SITE-DOCKER", "docker-compose.yml acessível pelo navegador", "Medium", r => r.Texto.Contains("services:"),
            "Mostra a arquitetura interna e muitas vezes senhas de banco nas variáveis.", "Não publique arquivos de infraestrutura na pasta do site."),
        new("/Dockerfile", "SITE-DOCKER", "Dockerfile acessível pelo navegador", "Low", r => Regex.IsMatch(r.Texto, @"(?im)^FROM\s+\S+"),
            "Revela como a aplicação é montada.", "Não publique arquivos de infraestrutura na pasta do site."),
        new("/package.json", "SITE-PACKAGE", "package.json acessível pelo navegador", "Low", r => JsonObjeto(r) && r.Texto.Contains("\"dependencies\""),
            "Lista as bibliotecas e versões usadas, facilitando procurar falhas conhecidas.", "Publique só a pasta 'dist' do build, não a raiz do projeto front."),
        new("/.vscode/settings.json", "SITE-IDE", "Configuração do VS Code acessível", "Low", JsonObjeto,
            "Configurações do editor revelam caminhos e às vezes variáveis locais.", "Não publique a pasta .vscode."),
        new("/.DS_Store", "SITE-DSSTORE", ".DS_Store acessível (lista arquivos da pasta)", "Low", r => r.Texto.Contains("Bud1"),
            "O .DS_Store do Mac lista os nomes dos arquivos da pasta, ajudando a achar outros arquivos esquecidos.", "Apague e adicione '.DS_Store' no .gitignore."),

        // ─── Páginas de diagnóstico ───────────────────────────
        new("/elmah.axd", "SITE-ELMAH", "Log de erros ELMAH público", "High", r => r.Texto.Contains("Error Log", StringComparison.OrdinalIgnoreCase),
            "O ELMAH mostra cada erro com stack trace, cookies e dados da requisição (às vezes sessões de outros usuários).",
            "Restrinja o ELMAH a acesso local (allowRemoteAccess=\"false\") ou exija login de administrador.", AceitaHtml: true),
        new("/trace.axd", "SITE-TRACE", "Trace do ASP.NET público", "High", r => r.Texto.Contains("Application Trace", StringComparison.OrdinalIgnoreCase),
            "O trace mostra requisições recentes com cabeçalhos, cookies e variáveis de servidor.",
            "Desligue o trace em produção: <trace enabled=\"false\" /> no web.config.", AceitaHtml: true),
        new("/phpinfo.php", "SITE-PHPINFO", "phpinfo() público", "Medium", r => r.Texto.Contains("PHP Version"),
            "Mostra versões, caminhos e variáveis de ambiente do servidor.", "Apague o arquivo.", AceitaHtml: true),

        // ─── Listagem de diretório ────────────────────────────
        .. new[] { "/uploads/", "/files/", "/logs/", "/log/", "/backup/", "/temp/", "/tmp/" }
            .Select(p => new Sonda(p, "SITE-LISTAGEM", $"Listagem de diretório aberta em {p}", "Medium", Listagem,
                "Com a listagem aberta, qualquer um navega pelos arquivos da pasta como num explorador de arquivos.",
                "No IIS desative 'Pesquisa no Diretório' (<directoryBrowse enabled=\"false\" />).", AceitaHtml: true)),
    ];

    /// <summary>
    /// Decide se a resposta é o arquivo de verdade, e não a página padrão do site
    /// (React devolve index.html com 200 para qualquer caminho).
    /// </summary>
    public static bool EstaExposto(Sonda aSonda, RespostaSonda aResposta, RespostaSonda? aBaseline)
    {
        if (!aResposta.Ok) return false;
        if (!aSonda.AceitaHtml && aResposta.PareceHtml) return false;
        if (aBaseline is { Ok: true } && MesmaResposta(aResposta, aBaseline)) return false;
        return aSonda.Validar(aResposta);
    }

    public static bool MesmaResposta(RespostaSonda a, RespostaSonda b)
    {
        if (a.Corpo.Length == 0 || b.Corpo.Length == 0) return false;
        var diff = Math.Abs(a.Corpo.Length - b.Corpo.Length);
        return diff <= Math.Max(16, b.Corpo.Length * 0.02);
    }

    /// <summary>Evidência sem segredo: só nomes de chaves e tamanho.</summary>
    public static string Evidencia(Sonda aSonda, RespostaSonda aResposta, List<AchadoArquivo> aSegredosDentro)
    {
        var sb = new StringBuilder($"HTTP {aResposta.Status}, {aResposta.Corpo.Length} bytes.");
        if (aSonda.Codigo == "SITE-ENV")
        {
            var chaves = _linhaEnv.Matches(aResposta.Texto).Select(m => m.Groups[1].Value).Distinct().Take(15).ToList();
            sb.Append($" Variáveis expostas: {string.Join(", ", chaves)} (valores ocultos).");
        }
        if (aSegredosDentro.Count > 0)
            sb.Append($" Contém {aSegredosDentro.Count} segredo(s): {string.Join("; ", aSegredosDentro.Select(s => s.Titulo).Distinct().Take(5))}.");
        return Mascara.Truncar(sb.ToString(), 1000);
    }

    // ─── JavaScript do front ────────────────────────────────

    private static readonly Regex _scriptSrc = new(@"(?i)<script[^>]+src\s*=\s*[""']([^""']+?\.m?js)(?:\?[^""']*)?[""']", RegexOptions.Compiled);
    private static readonly Regex _sourceMap = new(@"//[#@]\s*sourceMappingURL\s*=\s*(\S+\.map)", RegexOptions.Compiled);

    /// <summary>URLs dos scripts da página, só do mesmo servidor.</summary>
    public static List<Uri> ScriptsDaPagina(Uri aPagina, string aHtml, int aMax = 20) =>
        _scriptSrc.Matches(aHtml)
            .Select(m => Uri.TryCreate(aPagina, m.Groups[1].Value, out var u) ? u : null)
            .Where(u => u != null && u.Host.Equals(aPagina.Host, StringComparison.OrdinalIgnoreCase))
            .Select(u => u!)
            .DistinctBy(u => u.AbsoluteUri)
            .Take(aMax)
            .ToList();

    public static Uri? SourceMapDoScript(Uri aScript, string aJs)
    {
        var m = _sourceMap.Match(aJs);
        if (!m.Success || m.Groups[1].Value.StartsWith("data:")) return null;
        return Uri.TryCreate(aScript, m.Groups[1].Value, out var u) && u.Host == aScript.Host ? u : null;
    }
}
