using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Arquivos;

/// <summary>
/// Repositorio = pasta de código (o que vai para o git).
/// Pacote = .zip da pasta de publicação (o que vai para o servidor).
/// </summary>
public enum ContextoCodigo { Repositorio, Pacote }

/// <summary>Arquivo que não deveria existir naquele lugar, só pelo nome. Severidade null = não se aplica ao contexto.</summary>
public record RegraNome(
    string Codigo,
    string Titulo,
    Func<string, bool> Casa,
    string? SeveridadeRepositorio,
    string? SeveridadePacote,
    string PorQue,
    string ComoCorrigir);

public static class RegrasNome
{
    private static string Nome(string c) => RegrasConteudo.Nome(c).ToLowerInvariant();
    private static string Ext(string c) => RegrasConteudo.Ext(c).ToLowerInvariant();

    private static readonly string[] _sufixosExemplo = [".example", ".sample", ".template", ".dist", ".defaults", ".exemplo", ".modelo"];

    public static bool EhEnvReal(string aCaminho) =>
        RegrasConteudo.EhEnv(aCaminho) && !_sufixosExemplo.Any(s => Nome(aCaminho).EndsWith(s));

    private static readonly HashSet<string> _chaves = [".pfx", ".p12", ".key", ".jks", ".keystore", ".ppk"];
    private static readonly HashSet<string> _nomesChave = ["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"];
    private static readonly HashSet<string> _nomesCredencial = ["secrets.json", "credentials.json", "credentials.xml", ".git-credentials", ".pgpass", ".my.cnf", ".htpasswd", "client_secret.json", "service-account.json"];
    private static readonly HashSet<string> _bancos = [".bak", ".bacpac", ".mdf", ".ldf", ".dump", ".sqlite", ".sqlite3", ".db"];
    private static readonly HashSet<string> _compactados = [".zip", ".rar", ".7z", ".tar", ".gz", ".tgz"];

    private static bool TemPasta(string c, string aPasta) =>
        ("/" + c.ToLowerInvariant()).Contains("/" + aPasta + "/");

    private const string CorrigirGitignore =
        "Apague o arquivo do repositório com 'git rm --cached <arquivo>', adicione o nome no .gitignore e faça commit. " +
        "Se tinha senha dentro, troque a senha: ela continua no histórico do git.";

    public static readonly IReadOnlyList<RegraNome> Regras =
    [
        new("NOM-ENV", "Arquivo .env", EhEnvReal, "Critical", "Critical",
            "O .env guarda as senhas e chaves do ambiente. Ele existe para ficar SÓ na sua máquina/servidor, nunca no git nem no pacote.",
            "Coloque '.env' e '.env.*' no .gitignore, versione só um '.env.example' sem valores reais. " + CorrigirGitignore),

        new("NOM-CHAVE", "Chave privada ou certificado com chave", c => _chaves.Contains(Ext(c)) || _nomesChave.Contains(Nome(c)), "Critical", "Critical",
            "Arquivos .pfx/.key/id_rsa contêm chave privada: com eles alguém se passa pelo servidor ou acessa outros servidores.",
            "Remova o arquivo, gere uma chave/certificado novo e revogue o antigo. Instale certificados direto no servidor (repositório de certificados do Windows)."),

        new("NOM-PEM", "Arquivo .pem (pode conter chave privada)", c => Ext(c) == ".pem", "High", "High",
            "Arquivo .pem pode ser só o certificado público, mas muitas vezes traz a chave privada junto.",
            "Confira o conteúdo: se tiver 'PRIVATE KEY', trate como chave vazada. Certificados não devem morar no repositório."),

        new("NOM-CREDENCIAL", "Arquivo de credenciais", c => _nomesCredencial.Contains(Nome(c)), "Critical", "Critical",
            "O próprio nome diz: o arquivo existe para guardar credenciais.",
            CorrigirGitignore),

        new("NOM-DBCONF", "appsettings.Database.json (config local do banco)", c => Nome(c) == "appsettings.database.json" || (Nome(c).StartsWith("appsettings.") && Nome(c).EndsWith(".local.json")),
            "High", "Medium",
            "Pela convenção da RADINFO esse arquivo é local (string de conexão da máquina). No git ele vaza a conexão; no pacote pode sobrescrever a config do servidor.",
            CorrigirGitignore),

        new("NOM-BANCO", "Backup ou arquivo de banco de dados (.bak/.db/dump)", c => _bancos.Contains(Ext(c)) || (Ext(c) == ".sql" && Nome(c).Split('.', '_', '-').Any(p => p is "dump" or "backup" or "bkp" or "bak")),
            "High", "High",
            "Backup/dump de banco carrega dados reais de clientes. Fora do servidor de banco, é vazamento de dados (LGPD).",
            "Apague o arquivo do repositório/pacote e guarde backups só no servidor de backup. " + CorrigirGitignore),

        new("NOM-SQLPACOTE", "Script SQL dentro do pacote publicado", c => Ext(c) == ".sql", null, "Medium",
            "Scripts SQL não são usados pela aplicação em execução; no servidor web eles só revelam a estrutura do banco.",
            "Tire os .sql da publicação (no .csproj: <None Update=\"**\\*.sql\" CopyToPublishDirectory=\"Never\" />)."),

        new("NOM-COMPACTADO", "Arquivo compactado dentro do pacote", c => _compactados.Contains(Ext(c)), null, "Medium",
            "Um .zip dentro da publicação geralmente é um backup esquecido do site, com código e configs.",
            "Remova do pacote. Backups do site ficam fora da pasta publicada."),

        new("NOM-LOG", "Arquivo de log", c => Ext(c) == ".log", "Medium", "Medium",
            "Logs costumam ter dados de usuários, tokens e mensagens de erro internas.",
            "Coloque '*.log' e 'logs/' no .gitignore e grave logs fora da pasta publicada."),

        new("NOM-SOURCEMAP", "Source map (.map) no pacote", c => Nome(c).EndsWith(".js.map") || Nome(c).EndsWith(".css.map"), null, "Medium",
            "O .map permite reconstruir o código-fonte original do front, com comentários e nomes, direto do navegador.",
            "No vite.config.ts use build.sourcemap = false (ou 'hidden' e não publique os .map)."),

        new("NOM-DEVSETTINGS", "Configuração de desenvolvimento no pacote", c => Nome(c) is "appsettings.development.json" or "launchsettings.json", null, "Low",
            "Configuração de Dev não deveria ir para produção; às vezes tem URLs internas e chaves de teste.",
            "Marque esses arquivos para não serem publicados (CopyToPublishDirectory=\"Never\")."),

        new("NOM-IDE", "Pasta de configuração do editor", c => TemPasta(c, ".vscode") || TemPasta(c, ".idea") || TemPasta(c, ".vs"), "Low", "Low",
            "Pastas do editor guardam caminhos locais, configurações pessoais e às vezes variáveis de ambiente.",
            "Adicione '.vs/', '.idea/' e '.vscode/' (exceto o que a equipe compartilha de propósito) no .gitignore e fora do pacote."),
    ];

    public static List<AchadoArquivo> Avaliar(string aCaminho, ContextoCodigo aContexto)
    {
        var achados = new List<AchadoArquivo>();
        foreach (var regra in Regras)
        {
            var sev = aContexto == ContextoCodigo.Repositorio ? regra.SeveridadeRepositorio : regra.SeveridadePacote;
            if (sev == null || !regra.Casa(aCaminho)) continue;

            achados.Add(new AchadoArquivo
            {
                Frente = "Codigo",
                RegraCodigo = regra.Codigo,
                Titulo = regra.Titulo + (aContexto == ContextoCodigo.Repositorio ? " no repositório" : " no pacote de publicação"),
                Local = aCaminho,
                Severidade = sev,
                PorQue = regra.PorQue,
                ComoCorrigir = regra.ComoCorrigir,
            });
            break; // um achado de nome por arquivo basta
        }
        return achados;
    }

    /// <summary>Regras graves o bastante para avisar quando o arquivo já passou pelo histórico do git.</summary>
    public static bool EhGraveNoHistorico(string aCaminho) =>
        EhEnvReal(aCaminho) || _chaves.Contains(Ext(aCaminho)) || _nomesChave.Contains(Nome(aCaminho))
        || _nomesCredencial.Contains(Nome(aCaminho)) || Nome(aCaminho) == "appsettings.database.json";
}
