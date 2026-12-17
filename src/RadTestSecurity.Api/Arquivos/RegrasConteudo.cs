using System.Text.RegularExpressions;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Arquivos;

/// <summary>Uma regra que procura um segredo dentro do texto de um arquivo.</summary>
/// <param name="Padrao">Grupo nomeado "segredo" = valor a mascarar. Sem o grupo, nada é mascarado (ex.: cabeçalho de chave privada).</param>
/// <param name="Aplica">Recebe o caminho relativo (com /) e diz se a regra vale para esse arquivo.</param>
public record RegraConteudo(
    string Codigo,
    string Titulo,
    string Severidade,
    Regex Padrao,
    Func<string, bool> Aplica,
    string PorQue,
    string ComoCorrigir,
    bool IgnorarPlaceholder = true,
    bool IgnorarComEspaco = false);

public static class RegrasConteudo
{
    private const RegexOptions Op = RegexOptions.Compiled | RegexOptions.CultureInvariant;
    private const int MaxPorRegraPorArquivo = 5;

    // ─── Tipos de arquivo ───────────────────────────────────────
    private static readonly HashSet<string> _extCodigo = new(StringComparer.OrdinalIgnoreCase)
    { ".cs", ".vb", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".java", ".kt", ".php", ".go", ".rb", ".ps1", ".psm1", ".sh", ".bat", ".cmd", ".razor", ".cshtml", ".vue", ".svelte" };

    private static readonly HashSet<string> _extConfigChaveValor = new(StringComparer.OrdinalIgnoreCase)
    { ".properties", ".ini", ".yml", ".yaml", ".toml", ".cfg", ".conf", ".sh", ".bat", ".cmd", ".ps1" };

    public static string Nome(string aCaminho) => aCaminho[(aCaminho.LastIndexOf('/') + 1)..];
    public static string Ext(string aCaminho) => Path.GetExtension(Nome(aCaminho));

    public static bool EhEnv(string aCaminho)
    {
        var nome = Nome(aCaminho).ToLowerInvariant();
        return nome == ".env" || nome.StartsWith(".env.") || nome.EndsWith(".env");
    }

    private static bool Todos(string _) => true;
    private static bool Json(string c) => Ext(c).Equals(".json", StringComparison.OrdinalIgnoreCase);
    private static bool Codigo(string c) => _extCodigo.Contains(Ext(c));
    private static bool ChaveValor(string c) => EhEnv(c) || _extConfigChaveValor.Contains(Ext(c));
    private static bool WebConfig(string c) => Nome(c).StartsWith("web.", StringComparison.OrdinalIgnoreCase) && Nome(c).Contains(".config", StringComparison.OrdinalIgnoreCase);
    private static bool Npmrc(string c) => Nome(c) is ".npmrc" or ".yarnrc" or ".yarnrc.yml";

    // ─── Textos reaproveitados ──────────────────────────────────
    private const string PorQueSegredo =
        "Tudo que está no código vai para o git, para o pacote de publicação e para a máquina de quem clonar. " +
        "Uma senha ou chave ali dentro deixa de ser secreta: qualquer pessoa com acesso ao repositório (ou a um backup dele) consegue usar.";

    private const string CorrigirSegredoDotnet =
        "1) Troque a senha/chave (considere a atual vazada). " +
        "2) Tire o valor do arquivo: em .NET use 'dotnet user-secrets' no Dev e variável de ambiente ou appsettings só no servidor. " +
        "3) No front, nunca coloque segredo em variável VITE_/REACT_APP_: tudo isso vai para o navegador.";

    public static readonly IReadOnlyList<RegraConteudo> Regras =
    [
        new("COD-PRIVKEY", "Chave privada dentro do arquivo", "Critical",
            new(@"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----", Op),
            Todos,
            "Chave privada é a identidade do servidor ou do sistema. Com ela, alguém se passa pelo sistema ou decifra o tráfego.",
            "Remova o arquivo/trecho, gere uma chave nova e revogue a antiga. Guarde chaves no repositório de certificados do Windows ou num cofre (Key Vault), nunca no código.",
            IgnorarPlaceholder: false),

        new("COD-AWS", "Chave de acesso da AWS", "Critical",
            new(@"\b(?<segredo>(?:AKIA|ASIA)[0-9A-Z]{16})\b", Op),
            Todos, PorQueSegredo,
            "Desative a chave no console da AWS (IAM) agora e crie outra. Use variável de ambiente ou perfil da AWS CLI, nunca o código."),

        new("COD-GITHUB", "Token do GitHub", "Critical",
            new(@"\b(?<segredo>gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})\b", Op),
            Todos, PorQueSegredo,
            "Revogue o token em GitHub → Settings → Developer settings e gere outro. Guarde como secret do pipeline ou variável de ambiente."),

        new("COD-AIKEY", "Chave de API de IA (OpenAI/Anthropic)", "High",
            new(@"\b(?<segredo>sk-(?:ant-|proj-)?[A-Za-z0-9_\-]{20,})\b", Op),
            Todos, PorQueSegredo + " Chave de IA vazada vira conta alta no fim do mês.",
            "Revogue a chave no painel do fornecedor e gere outra. Chame a IA só pelo backend, lendo a chave de variável de ambiente."),

        new("COD-SLACK", "Token do Slack", "High",
            new(@"\b(?<segredo>xox[abposr]-[0-9A-Za-z\-]{10,})\b", Op),
            Todos, PorQueSegredo,
            "Revogue o token no painel do app do Slack e guarde o novo fora do código."),

        new("COD-GOOGLE", "Chave de API do Google", "Medium",
            new(@"\b(?<segredo>AIza[0-9A-Za-z\-_]{35})\b", Op),
            Todos,
            "Algumas chaves do Google (Maps, Firebase) ficam mesmo no front, mas sem restrição qualquer um usa a cota de vocês.",
            "No Google Cloud Console, restrinja a chave por domínio/IP e por API. Se ela não precisa estar no front, tire do código."),

        new("COD-CONNSTR", "Senha em string de conexão", "Critical",
            new(@"(?i)(?:server|data source|host|addr|address)\s*=[^;""'\r\n]*;[^""'\r\n]*?(?:password|pwd)\s*=\s*(?<segredo>[^;""'\r\n]+)", Op),
            Todos,
            "String de conexão com senha dá acesso direto ao banco de dados, passando por cima de toda a segurança da aplicação.",
            "Troque a senha do usuário do banco. Use 'Integrated Security=true' (usuário do Windows/pool do IIS) ou guarde a string em user-secrets no Dev e variável de ambiente no servidor. Nunca no appsettings.json versionado."),

        new("COD-URICRED", "Usuário e senha dentro de URL de conexão", "Critical",
            new(@"(?i)\b(?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql|mssql|redis|amqps?|ftp|sftp)://[^:\s/""'@]+:(?<segredo>[^@\s""']+)@", Op),
            Todos,
            "A URL carrega usuário e senha do serviço; quem lê o arquivo entra no banco/fila/servidor.",
            "Troque a senha e monte a URL em tempo de execução a partir de variável de ambiente."),

        new("COD-JSONSEGREDO", "Segredo escrito em arquivo de configuração", "High",
            new(@"(?i)""(?<chave>[\w.\-]*(?:secret|secretkey|password|passwd|senha|apikey|api_key|api-key|clientsecret|client_secret|accesskey|access_key|privatekey|private_key|token|jwtkey|signingkey))""\s*:\s*""(?<segredo>[^""]{6,})""", Op),
            Json, PorQueSegredo, CorrigirSegredoDotnet,
            IgnorarComEspaco: true),

        new("COD-ENVSEGREDO", "Segredo em arquivo de variáveis/config", "High",
            new(@"(?im)^\s*(?:export\s+|set\s+|\$env:)?(?<chave>[A-Za-z0-9_.\-]*(?:SECRET|PASSWORD|PASSWD|PWD|SENHA|TOKEN|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CLIENT_?SECRET|CONN(?:ECTION)?_?STRING)[A-Za-z0-9_]*)\s*[=:]\s*[""']?(?<segredo>[^""'\s]{6,})", Op), // '#' pode fazer parte da senha; comentário de .env vem depois de espaço
            ChaveValor, PorQueSegredo, CorrigirSegredoDotnet,
            IgnorarComEspaco: true),

        new("COD-CODIGOSENHA", "Senha ou chave escrita direto no código", "Medium",
            new(@"(?i)\b(?<chave>\w*(?:senha|password|passwd|pwd|secret|segredo|apikey|api_key|token)\w*)\s*(?:=|:|=>)\s*@?[""'](?<segredo>[^""'\r\n]{6,})[""']", Op),
            Codigo,
            "Senha 'chumbada' no código vai junto para o git e para o pacote; para trocar precisa recompilar e publicar de novo.",
            CorrigirSegredoDotnet,
            IgnorarComEspaco: true),

        new("COD-JWT", "Token JWT fixo no arquivo", "Medium",
            new(@"\b(?<segredo>eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b", Op),
            Todos,
            "Um token JWT válido é uma sessão logada pronta para uso. Deixado no código, qualquer um reaproveita.",
            "Remova o token e gere-o em tempo de execução (login). Para testes, use tokens de curta duração criados no próprio teste."),

        new("COD-NPMRC", "Token de registro npm no .npmrc", "High",
            new(@"(?i)_(?:authToken|auth|password)\s*=\s*(?<segredo>[^\s]+)", Op),
            Npmrc, PorQueSegredo,
            "Revogue o token no registro npm. Use '${NPM_TOKEN}' no .npmrc e defina NPM_TOKEN como variável de ambiente/secret do pipeline."),

        new("COD-WEBDEBUG", "web.config com compilação em modo debug", "Medium",
            new(@"(?i)<compilation[^>]*debug\s*=\s*""true""", Op),
            WebConfig,
            "Modo debug em produção deixa a aplicação mais lenta e mostra detalhes internos em caso de erro.",
            "Use debug=\"false\" no web.config de produção (ou uma transformação Web.Release.config).",
            IgnorarPlaceholder: false),

        new("COD-WEBERROS", "web.config mostrando erros detalhados", "Medium",
            new(@"(?i)<customErrors[^>]*mode\s*=\s*""Off""", Op),
            WebConfig,
            "Com customErrors Off, a tela de erro mostra stack trace, caminhos e às vezes trechos de SQL para qualquer visitante.",
            "Use mode=\"RemoteOnly\" ou \"On\" com uma página de erro genérica.",
            IgnorarPlaceholder: false),

        new("COD-WEBDEVENV", "web.config publicando em ambiente Development", "High",
            new(@"(?i)name\s*=\s*""ASPNETCORE_ENVIRONMENT""\s+value\s*=\s*""Development""", Op),
            WebConfig,
            "Em Development o ASP.NET Core mostra a página de exceção detalhada e liga o Swagger para todo mundo.",
            "Remova a variável do web.config publicado ou use \"Production\". Configure o ambiente no pool do IIS.",
            IgnorarPlaceholder: false),
    ];

    /// <summary>Regras que fazem sentido ao ler JavaScript baixado do site.</summary>
    public static readonly IReadOnlyList<RegraConteudo> RegrasBundleJs = Regras
        .Where(r => r.Codigo is "COD-PRIVKEY" or "COD-AWS" or "COD-GITHUB" or "COD-AIKEY" or "COD-SLACK"
                    or "COD-GOOGLE" or "COD-CONNSTR" or "COD-URICRED" or "COD-CODIGOSENHA" or "COD-JWT")
        .Select(r => r with { Aplica = Todos })
        .ToList();

    /// <summary>
    /// Procura segredos no texto. <paramref name="aCaminho"/> é relativo, com '/'.
    /// <paramref name="aLocalBase"/> é o que aparece no achado (caminho do arquivo ou URL).
    /// </summary>
    public static List<AchadoArquivo> Analisar(
        string aCaminho, string aTexto, string aFrente, string? aLocalBase = null,
        IReadOnlyList<RegraConteudo>? aRegras = null)
    {
        var achados = new List<AchadoArquivo>();
        var local = aLocalBase ?? aCaminho;

        foreach (var regra in aRegras ?? Regras)
        {
            if (!regra.Aplica(aCaminho)) continue;

            var qtd = 0;
            foreach (Match m in regra.Padrao.Matches(aTexto))
            {
                var grupo = m.Groups["segredo"];
                var segredo = grupo.Success ? grupo.Value.Trim() : null;

                if (segredo != null)
                {
                    if (regra.IgnorarPlaceholder && Mascara.EhPlaceholder(segredo)) continue;
                    if (regra.IgnorarComEspaco && segredo.Any(char.IsWhiteSpace)) continue;
                }

                var linha = 1 + CountNewlines(aTexto, m.Index);
                var chave = m.Groups["chave"].Success ? $" ({m.Groups["chave"].Value})" : "";

                achados.Add(new AchadoArquivo
                {
                    Frente = aFrente,
                    RegraCodigo = regra.Codigo,
                    Titulo = regra.Titulo + chave,
                    Local = $"{local}:{linha}",
                    Severidade = regra.Severidade,
                    Evidencia = Mascara.Truncar(Mascara.Trecho(aTexto, m.Index, m.Length, segredo), 400),
                    PorQue = regra.PorQue,
                    ComoCorrigir = regra.ComoCorrigir,
                });

                if (++qtd >= MaxPorRegraPorArquivo) break;
            }
        }
        return achados;
    }

    private static int CountNewlines(string aTexto, int aAte)
    {
        var n = 0;
        for (var i = 0; i < aAte && i < aTexto.Length; i++)
            if (aTexto[i] == '\n') n++;
        return n;
    }
}
