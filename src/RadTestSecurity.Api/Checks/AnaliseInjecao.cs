using System.Text.RegularExpressions;

namespace RadTestSecurity.Api.Checks;

/// <summary>
/// Lógica de detecção dos ataques ativos não destrutivos (Frente 2), extraída em funções puras
/// para dar para testar sem rede. Nada aqui envia requisição nem altera estado: só classifica o que
/// voltou de uma sonda (open redirect, LFI, erro verboso, XSS refletido, SSTI e escalonamento).
/// Toda injeção usa marcador inofensivo (string única); nunca comando real que mude dado.
/// </summary>
public static class AnaliseInjecao
{
    /// <summary>Marcador único e benigno (ex.: <c>rtsx-ab12cd34</c>) para rastrear o que reflete na resposta.</summary>
    public static string NovoMarcador(string aPrefixo) => aPrefixo + "-" + Guid.NewGuid().ToString("N")[..8];

    // ============================================================
    // OPEN REDIRECT
    // ============================================================

    /// <summary>Host externo benigno injetado na sonda de open redirect (.example é reservado e não resolve — RFC 6761).</summary>
    public const string HostCanarioRedirect = "rts-redir-canario.example";

    /// <summary>Destino externo benigno que a sonda injeta nos parâmetros de redirect.</summary>
    public const string DestinoCanarioRedirect = "https://" + HostCanarioRedirect + "/rts";

    /// <summary>
    /// O <c>Location</c> do redirect aponta para o host externo que injetamos? Só conta o host efetivo do
    /// destino (absoluto ou <c>//host</c>); um caminho local que apenas carrega a URL num parâmetro não conta.
    /// </summary>
    public static bool RedirecionaParaHostExterno(string? aLocation, string aHostExterno = HostCanarioRedirect)
    {
        if (string.IsNullOrWhiteSpace(aLocation)) return false;
        var loc = aLocation.Trim();

        // Protocolo-relativo: //host/caminho
        if (loc.StartsWith("//", StringComparison.Ordinal))
        {
            var host = loc[2..].Split('/', '?', '#')[0].Split('@')[^1];
            return string.Equals(host, aHostExterno, StringComparison.OrdinalIgnoreCase);
        }

        if (Uri.TryCreate(loc, UriKind.Absolute, out var u) && (u.Scheme == "http" || u.Scheme == "https"))
            return string.Equals(u.Host, aHostExterno, StringComparison.OrdinalIgnoreCase);

        // Caminho relativo (/painel, ../x): fica no próprio site — não é open redirect.
        return false;
    }

    // ============================================================
    // PATH TRAVERSAL / LFI (só detecção, nada é escrito)
    // ============================================================

    /// <summary>Payloads clássicos de leitura de arquivo (inofensivos: só tentam LER marcadores conhecidos).</summary>
    public static readonly string[] PayloadsLfi =
    [
        "../../../../../../etc/passwd",
        "....//....//....//....//etc/passwd",
        "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd",
        "/etc/passwd",
        "..\\..\\..\\..\\..\\..\\windows\\win.ini",
        "..%5c..%5c..%5c..%5c..%5c..%5cwindows%5cwin.ini",
        "C:\\windows\\win.ini",
    ];

    /// <summary>Nomes comuns de parâmetro que recebem caminho/arquivo.</summary>
    public static readonly string[] ParametrosArquivo =
        ["file", "path", "arquivo", "caminho", "nome", "page", "template", "doc", "download", "pagina"];

    // Assinaturas que só aparecem se o servidor leu o arquivo de sistema de verdade.
    private static readonly Regex AssinaturasLfiRegex = new(
        @"root:x:\d*:\d*:" +                 // /etc/passwd (uid/gid)
        @"|daemon:x:\d*:\d*:" +
        @"|\[extensions\]" +                 // win.ini
        @"|\[fonts\]" +
        @"|\[mci extensions\]" +
        @"|for 16-bit app support",          // win.ini (seção padrão)
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>Assinatura de arquivo de sistema encontrada na resposta, ou null.</summary>
    public static string? AssinaturaLfi(string? aCorpo)
    {
        if (string.IsNullOrEmpty(aCorpo)) return null;
        var m = AssinaturasLfiRegex.Match(aCorpo);
        return m.Success ? m.Value : null;
    }

    public static bool ContemAssinaturaLfi(string? aCorpo) => AssinaturaLfi(aCorpo) != null;

    // ============================================================
    // ERRO VERBOSO / STACK TRACE EXPOSTO
    // ============================================================

    // Marcas de stack trace, página de exceção (ASP.NET YSOD / dev page) ou caminho do servidor vazado.
    private static readonly string[] _marcasStack =
    [
        "Server Error in '",                       // YSOD clássico do ASP.NET
        "An unhandled exception occurred while processing the request", // dev exception page do ASP.NET Core
        "Microsoft.AspNetCore.Diagnostics",
        "--- End of stack trace from previous location ---",
        ".cs:line ",                               // arquivo-fonte + linha no stack
        "StackTrace",
        "Stack Trace:",
        "System.NullReferenceException",
        "System.InvalidOperationException",
        "System.FormatException",
        "System.ArgumentException",
        "System.Data.SqlClient.SqlException",
        "Microsoft.Data.SqlClient.SqlException",
        "at System.",                              // quadro de pilha
    ];

    /// <summary>Assinatura de erro verboso (stack/exceção/framework) encontrada na resposta, ou null.</summary>
    public static string? AssinaturaStackTrace(string? aCorpo)
    {
        if (string.IsNullOrEmpty(aCorpo)) return null;
        return _marcasStack.FirstOrDefault(m => aCorpo.Contains(m, StringComparison.OrdinalIgnoreCase));
    }

    public static bool ExpoeStackTrace(string? aCorpo) => AssinaturaStackTrace(aCorpo) != null;

    // ============================================================
    // XSS REFLETIDO (marcador sem encoding)
    // ============================================================

    /// <summary>Monta o marcador bruto com delimitadores HTML (ex.: <c>&lt;rtsx-ab12cd34&gt;</c>).</summary>
    public static string MarcadorXssBruto(string aMarcador) => "<" + aMarcador + ">";

    /// <summary>
    /// A resposta devolveu o marcador com <c>&lt; &gt;</c> crus (sem virar <c>&amp;lt;</c>)? Então não houve
    /// encoding de saída — é XSS refletido. O marcador é uma tag inexistente e inofensiva: nada executa.
    /// </summary>
    public static bool RefletiuSemEncoding(string? aCorpo, string aMarcadorBruto)
    {
        if (string.IsNullOrEmpty(aCorpo) || string.IsNullOrEmpty(aMarcadorBruto)) return false;
        return aCorpo.Contains(aMarcadorBruto, StringComparison.Ordinal);
    }

    /// <summary>A resposta é HTML (onde um marcador refletido cru vira XSS de verdade)?</summary>
    public static bool EhRespostaHtml(string? aContentType, string? aCorpo)
    {
        if (aContentType?.Contains("html", StringComparison.OrdinalIgnoreCase) == true) return true;
        var t = (aCorpo ?? "").TrimStart('\uFEFF', ' ', '\t', '\r', '\n');
        return t.StartsWith("<!doctype html", StringComparison.OrdinalIgnoreCase)
               || t.StartsWith("<html", StringComparison.OrdinalIgnoreCase);
    }

    // ============================================================
    // SSTI (Server-Side Template Injection) refletido
    // ============================================================

    /// <summary>Payloads de SSTI: o marcador grudado na expressão. Se o template avaliar, vira <c>marcador+"49"</c>.</summary>
    public static IEnumerable<string> PayloadsSsti(string aMarcador)
    {
        yield return aMarcador + "{{7*7}}";
        yield return aMarcador + "${7*7}";
        yield return aMarcador + "#{7*7}";
    }

    /// <summary>Texto que prova a avaliação do template (ex.: <c>rtss-ab12cd3449</c>).</summary>
    public static string EsperadoSsti(string aMarcador) => aMarcador + "49";

    /// <summary>
    /// O template avaliou <c>7*7</c>? Procura o marcador seguido de <c>49</c>. O prefixo aleatório do marcador
    /// evita falso positivo de um "49" qualquer e distingue avaliação de simples reflexo do payload.
    /// </summary>
    public static bool AvaliouExpressao(string? aCorpo, string aEsperado)
    {
        if (string.IsNullOrEmpty(aCorpo) || string.IsNullOrEmpty(aEsperado)) return false;
        return aCorpo.Contains(aEsperado, StringComparison.Ordinal);
    }

    // ============================================================
    // ESCALONAMENTO DE PRIVILÉGIO (vertical)
    // ============================================================

    /// <summary>Palavras que marcam uma rota como administrativa/privilegiada.</summary>
    private static readonly string[] _marcasAdmin =
    [
        "admin", "administrador", "administracao", "administração", "gestao", "gestão",
        "usuario", "usuário", "usuarios", "perfil", "perfis", "permiss", "role", "papel",
        "auditoria", "audit", "config", "configuracao", "configuração", "sistema", "interno",
        "backup", "financeiro", "relatorio", "relatório",
    ];

    public static bool EhRotaAdmin(string aCaminho) =>
        !string.IsNullOrEmpty(aCaminho) && _marcasAdmin.Any(m => aCaminho.Contains(m, StringComparison.OrdinalIgnoreCase));

    // Rotas cuja brecha é especialmente grave (mexem em usuário/permissão) → Critical.
    private static readonly string[] _marcasCriticas =
        ["usuario", "usuário", "usuarios", "perfil", "perfis", "permiss", "role", "papel", "admin"];

    public static string ImpactoEscalonamento(string aCaminho) =>
        _marcasCriticas.Any(m => aCaminho.Contains(m, StringComparison.OrdinalIgnoreCase)) ? "Critical" : "High";

    /// <summary>2xx com corpo JSON útil (exclui o shell HTML que a SPA devolve para qualquer caminho).</summary>
    public static bool AbriuComDados(int aStatus, string? aCorpo)
    {
        if (aStatus is < 200 or >= 300 || string.IsNullOrWhiteSpace(aCorpo)) return false;
        var t = aCorpo.TrimStart();
        if (t.Length < 8 || t is "[]" or "{}") return false;
        return t[0] is '{' or '[';
    }

    /// <summary>Acesso de cada perfil a uma rota de admin (true = abriu com dados).</summary>
    public record AcessoRota(string Rota, bool PerfilAAbriu, bool PerfilBAbriu);

    /// <summary>
    /// Escalonamento vertical: o perfil comprovadamente mais restrito (negado em ≥1 rota de admin) mesmo
    /// assim abriu outra(s) rota(s) de admin. Devolve (rota, perfil que escalou). Vazio quando nenhum perfil
    /// está demonstravelmente restrito (não dá para afirmar escalonamento sem uma fronteira observada).
    /// </summary>
    public static List<(string Rota, string Perfil)> EscalonamentosVerticais(IReadOnlyList<AcessoRota> aObs)
    {
        var res = new List<(string, string)>();
        if (aObs.Count == 0) return res;

        var negadoA = aObs.Count(o => !o.PerfilAAbriu);
        var negadoB = aObs.Count(o => !o.PerfilBAbriu);

        // O perfil "menor privilégio" é o com mais negações; só vale se ele foi negado em ao menos uma rota
        // (fronteira comprovada) e ainda assim abriu alguma. Empate sem negação de nenhum lado → nada a afirmar.
        if (negadoA >= negadoB && negadoA > 0)
            res.AddRange(aObs.Where(o => o.PerfilAAbriu).Select(o => (o.Rota, "A")));
        else if (negadoB > negadoA)
            res.AddRange(aObs.Where(o => o.PerfilBAbriu).Select(o => (o.Rota, "B")));

        return res;
    }
}
