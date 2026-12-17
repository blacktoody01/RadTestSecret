namespace RadTestSecurity.Api.Recon;

/// <summary>Reconhecimento de tecnologia e caminhos administrativos por assinatura.</summary>
public static class Assinaturas
{
    private static readonly (string Chave, string Valor, string Tech)[] _headers =
    [
        ("server", "nginx", "Nginx"),
        ("server", "apache", "Apache"),
        ("server", "iis", "IIS"),
        ("server", "kestrel", "Kestrel/ASP.NET Core"),
        ("x-powered-by", "asp.net", "ASP.NET"),
        ("x-powered-by", "php", "PHP"),
        ("x-aspnet-version", "", "ASP.NET (versão exposta)"),
        ("x-generator", "wordpress", "WordPress"),
        ("x-drupal-cache", "", "Drupal"),
        ("x-shopify-stage", "", "Shopify"),
        ("via", "cloudfront", "CloudFront"),
        ("cf-ray", "", "Cloudflare"),
        ("x-vercel-id", "", "Vercel"),
        ("x-amz-cf-id", "", "CloudFront"),
        ("x-github-request-id", "", "GitHub Pages"),
        ("x-azure-ref", "", "Azure"),
    ];

    private static readonly (string Trecho, string Tech)[] _corpo =
    [
        ("__NEXT_DATA__", "Next.js"),
        ("/_next/static", "Next.js"),
        ("data-reactroot", "React"),
        ("ng-version", "Angular"),
        ("wp-content", "WordPress"),
        ("/static/js/main.", "Create React App"),
        ("django", "Django"),
        ("laravel", "Laravel"),
    ];

    public static List<(string Chave, string Valor, string Tech)> Detectar(
        Dictionary<string, string> aHeaders, string aCorpo)
    {
        var achados = new List<(string, string, string)>();

        foreach (var (chave, valor, tech) in _headers)
        {
            if (!aHeaders.TryGetValue(chave, out var conteudo)) continue;
            if (valor.Length == 0 || conteudo.Contains(valor, StringComparison.OrdinalIgnoreCase))
                achados.Add((chave, conteudo.Length > 200 ? conteudo[..200] : conteudo, tech));
        }

        foreach (var (trecho, tech) in _corpo)
            if (aCorpo.Contains(trecho, StringComparison.OrdinalIgnoreCase) && !achados.Any(a => a.Item3 == tech))
                achados.Add(("corpo", trecho, tech));

        return achados;
    }

    /// <summary>Caminhos que, se responderem 200/401/403, indicam superfície administrativa.</summary>
    public static readonly (string Caminho, string Nome)[] Paineis =
    [
        ("/swagger", "Swagger"),
        ("/swagger/index.html", "Swagger UI"),
        ("/swagger/v1/swagger.json", "Contrato OpenAPI"),
        ("/openapi.json", "Contrato OpenAPI"),
        ("/api-docs", "Documentação de API"),
        ("/admin", "Painel administrativo"),
        ("/administrador", "Painel administrativo"),
        ("/hangfire", "Hangfire"),
        ("/elmah.axd", "ELMaL"),
        ("/phpmyadmin", "phpMyAdmin"),
        ("/adminer.php", "Adminer"),
        ("/.well-known/security.txt", "security.txt"),
        ("/robots.txt", "robots.txt"),
        ("/sitemap.xml", "sitemap.xml"),
    ];

    /// <summary>Lista curta de subdomínios comuns. Sem DNS wildcard, cada acerto é superfície nova.</summary>
    public static readonly string[] Subdominios =
    [
        "www", "app", "api", "apis", "admin", "portal", "painel", "sistema", "erp", "crm",
        "homolog", "homologacao", "hml", "staging", "stage", "dev", "develop", "test", "teste",
        "qa", "uat", "preprod", "prod", "beta", "sandbox", "lab", "demo", "treinamento",
        "intranet", "interno", "corp", "vpn", "remote", "acesso", "sso", "auth", "login", "id",
        "mail", "webmail", "smtp", "imap", "pop", "mx", "ns1", "ns2", "dns",
        "ftp", "sftp", "files", "arquivos", "download", "uploads", "static", "cdn", "assets", "media",
        "img", "images", "docs", "wiki", "confluence", "jira", "git", "gitlab", "jenkins", "ci",
        "build", "deploy", "monitor", "grafana", "kibana", "prometheus", "zabbix", "status",
        "db", "sql", "mongo", "redis", "backup", "backups", "old", "novo", "new", "v2", "mobile",
        "ws", "webservice", "soap", "graphql", "relatorios", "bi", "dw", "etl", "cpanel", "webdisk",
    ];
}
