using System.Text.RegularExpressions;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Arquivos;

/// <summary>
/// Análise estática (SAST) do código-fonte: procura padrões que viram brecha em produção,
/// com foco no que é comum em sistemas .NET + Dapper + React.
/// Uso: um analisador por varredura → Analisar(arquivo) para cada fonte → Resultado() no fim.
/// </summary>
public sealed class AnalisadorCodigo
{
    private const RegexOptions Op = RegexOptions.Compiled | RegexOptions.CultureInvariant;
    private const int MaxPorRegraPorArquivo = 10;

    private static readonly HashSet<string> _extCSharp = new(StringComparer.OrdinalIgnoreCase) { ".cs", ".cshtml", ".razor" };
    private static readonly HashSet<string> _extJs = new(StringComparer.OrdinalIgnoreCase) { ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".vue" };

    private readonly List<AchadoArquivo> _achados = [];
    private readonly List<AchadoArquivo> _semAutorizacao = [];
    private bool _temAutorizacaoGlobal;

    public static bool Aplica(string aCaminho)
    {
        var ext = RegrasConteudo.Ext(aCaminho);
        if (!_extCSharp.Contains(ext) && !_extJs.Contains(ext)) return false;
        return !EhTesteOuGerado(aCaminho);
    }

    /// Testes e código gerado têm payloads e padrões de propósito.
    private static bool EhTesteOuGerado(string aCaminho)
    {
        var c = aCaminho.Replace('\\', '/').ToLowerInvariant();
        return c.Contains("/tests/") || c.StartsWith("tests/") || c.Contains(".tests/") || c.Contains("/test/") ||
               c.Contains(".test.") || c.Contains(".spec.") || c.Contains("/migrations/") ||
               c.EndsWith(".designer.cs") || c.EndsWith(".g.cs") || c.EndsWith(".min.js") || c.Contains("/dist/") ||
               c.Contains("/wwwroot/lib/");
    }

    public void Analisar(string aCaminho, string aTexto)
    {
        if (!Aplica(aCaminho)) return;
        var ehCs = _extCSharp.Contains(RegrasConteudo.Ext(aCaminho));
        var linhas = aTexto.Split('\n');

        if (ehCs)
        {
            if (AutorizacaoGlobal.IsMatch(aTexto)) _temAutorizacaoGlobal = true;
            SqlMontadoCSharp(aCaminho, aTexto);
            ControllersSemAutorizacao(aCaminho, aTexto);
            ForaDeDevelopment(aCaminho, linhas);
        }
        else
        {
            SqlMontadoJs(aCaminho, aTexto);
        }

        foreach (var regra in RegrasLinha)
        {
            if (regra.SoCSharp && !ehCs || regra.SoJs && ehCs) continue;
            var qtd = 0;
            for (var i = 0; i < linhas.Length && qtd < MaxPorRegraPorArquivo; i++)
            {
                var linha = linhas[i];
                if (EhComentario(linha)) continue;
                var alvo = regra.TextoCru ? linha : SemTextos(linha);
                if (!regra.Padrao.IsMatch(alvo)) continue;
                if (regra.Condicao != null && !regra.Condicao(alvo, aTexto)) continue;
                Adicionar(regra.Codigo, regra.Titulo, regra.Severidade, aCaminho, i + 1, linha, regra.PorQue, regra.ComoCorrigir);
                qtd++;
            }
        }
    }

    /// Achados finais. Controllers sem [Authorize] só contam se não houver política global de autorização.
    public List<AchadoArquivo> Resultado() =>
        _temAutorizacaoGlobal ? [.. _achados] : [.. _achados, .. _semAutorizacao];

    // ============================================================
    // SQL MONTADO COM ENTRADA (SQL INJECTION)
    // ============================================================

    private static readonly Regex PareceSql = new(
        @"(?is)\bselect\b.+?\bfrom\b|\binsert\s+into\b|\bupdate\s+[\w\[\].]+\s+set\b|\bdelete\s+from\b|\bwhere\s+[\w\[\].]+\s*(?:=|<|>|like\b|in\b)|\border\s+by\b|\bexec(?:ute)?\s+[\w\[\].]+|\bmerge\s+into\b",
        Op);

    // $"...", $@"...", @$"...", $"""...""" (raw, com 1+ cifrões)
    private static readonly Regex StringInterpolada = new(
        @"(?<raw>\$+""""""[\s\S]*?"""""")|(?<verb>(?:\$@|@\$)""(?:[^""]|"""")*"")|(?<reg>\$""(?:[^""\\\r\n]|\\.)*"")",
        Op);

    private static readonly Regex Buraco = new(@"(?<!\{)\{(?!\{)(?<expr>[^{}:]+)(?::[^{}]*)?\}", Op);

    // "...SQL..." + variavel   |   variavel + "...SQL..."
    private static readonly Regex StringComum = new(@"(?<!\$|@)""(?:[^""\\\r\n]|\\.)*""", Op);
    private static readonly Regex ConcatDepois = new(@"^\s*\+\s*(?!\s*"")[A-Za-z_(]", Op);
    private static readonly Regex ConcatAntes = new(@"[A-Za-z_)\]]\s*\+\s*$", Op);

    private const string PorQueSql =
        "O SQL é montado juntando texto com valores. Se algum valor vier do usuário (filtro, busca, id, nome...), " +
        "ele pode fechar a aspa e escrever o próprio SQL: ler qualquer tabela, apagar dados ou criar usuário. É a falha nº 1 em sistemas com Dapper/ADO.";
    private const string CorrigirSql =
        "Use parâmetros: Dapper → conn.Query(\"... WHERE Id = @Id\", new { Id = id }); ADO → cmd.Parameters.AddWithValue(\"@Id\", id); " +
        "EF → FromSqlInterpolated / ExecuteSqlInterpolated (parametrizam sozinhos). Nome de coluna/ordem que precisa variar: escolha de uma lista fixa (switch), nunca do texto do usuário.";

    private void SqlMontadoCSharp(string aCaminho, string aTexto)
    {
        var qtd = 0;
        foreach (Match m in StringInterpolada.Matches(aTexto))
        {
            if (qtd >= MaxPorRegraPorArquivo) break;
            var literal = m.Value;
            var semBuracos = Buraco.Replace(literal, " X ");
            if (!PareceSql.IsMatch(semBuracos)) continue;

            var buracos = Buraco.Matches(literal).Select(b => b.Groups["expr"].Value.Trim())
                .Where(e => !BuracoSeguro(e)).ToList();
            if (buracos.Count == 0) continue;
            if (LinhaEhComentario(aTexto, m.Index)) continue;

            var antes = aTexto[Math.Max(0, m.Index - 80)..m.Index];
            var ef = Regex.IsMatch(antes, @"\b(?:FromSqlInterpolated|ExecuteSqlInterpolated(?:Async)?|SqlQuery)\s*\(\s*$");
            if (ef) continue; // EF parametriza strings interpoladas nesses métodos

            var lista = string.Join(", ", buracos.Take(5).Select(b => "{" + b + "}"));
            if (buracos.All(EhFragmentoInterno))
                Adicionar("SAST-SQL-FRAGMENTO", "SQL com tabela/coluna/filtro dinâmico (conferir origem)", "Medium",
                    aCaminho, Linha(aTexto, m.Index), literal,
                    $"O SQL recebe pedaços montados no código ({lista}). Se algum deles puder vir do usuário (ordenação, coluna, filtro da tela), vira SQL injection.",
                    "Garanta que o valor sai de uma lista fixa do código (switch/dicionário com nomes permitidos) e nunca do texto recebido. Valores de filtro vão como @parâmetro.");
            else
                Adicionar("SAST-SQL-INTERPOLADO", "SQL montado com interpolação de valores ($\"...{x}...\")", "High",
                    aCaminho, Linha(aTexto, m.Index), literal,
                    PorQueSql + $" Valores inseridos: {lista}.", CorrigirSql);
            qtd++;
        }

        foreach (Match m in StringComum.Matches(aTexto))
        {
            if (qtd >= MaxPorRegraPorArquivo) break;
            if (!PareceSql.IsMatch(m.Value)) continue;
            var depois = aTexto.AsSpan(m.Index + m.Length, Math.Min(40, aTexto.Length - m.Index - m.Length)).ToString();
            var antes = aTexto[Math.Max(0, m.Index - 40)..m.Index];
            if (!ConcatDepois.IsMatch(depois) && !ConcatAntes.IsMatch(antes)) continue;
            if (LinhaEhComentario(aTexto, m.Index)) continue;

            Adicionar("SAST-SQL-CONCATENADO", "SQL montado com concatenação (\"... \" + valor)", "High",
                aCaminho, Linha(aTexto, m.Index), LinhaInteira(aTexto, m.Index), PorQueSql, CorrigirSql);
            qtd++;
        }
    }

    /// Nome típico de pedaço de SQL montado pelo próprio código (tabela, filtro, ordenação), não de valor digitado.
    private static readonly Regex FragmentoInterno = new(
        @"(?i)^(?:_|a)?(?:tabela|table|nometabela|schema|filtro|filtros|where|clausula\w*|condicao|condicoes|ordem|ordenacao|order\w*|orderby|colunas?|campos?|join\w*|top|limite|paginacao|sqlbase|sql\w*)$",
        Op);

    private static bool EhFragmentoInterno(string aExpr) => FragmentoInterno.IsMatch(aExpr.Trim());

    /// Troca o conteúdo de "...", '...' e `...` por vazio: regras de código não disparam por texto de mensagem.
    internal static string SemTextos(string aLinha) =>
        Regex.Replace(aLinha, @"@""(?:[^""]|"""")*""|\$?""(?:[^""\\]|\\.)*""|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`", "\"\"");

    /// Buracos que não carregam entrada do usuário: nameof, constantes em MAIÚSCULAS, números, tabela fixa do código.
    private static bool BuracoSeguro(string aExpr)
    {
        var e = aExpr.Trim();
        return e.StartsWith("nameof(") || Regex.IsMatch(e, @"^\d+$") || Regex.IsMatch(e, @"^[A-Z][A-Z0-9_]*$") ||
               Regex.IsMatch(e, @"^(?:[A-Z]\w*\.)*[A-Z][A-Za-z0-9]*Tabela\w*$");
    }

    private static readonly Regex TemplateJs = new(@"`(?:[^`\\]|\\.)*`", Op);

    private void SqlMontadoJs(string aCaminho, string aTexto)
    {
        var qtd = 0;
        foreach (Match m in TemplateJs.Matches(aTexto))
        {
            if (qtd >= MaxPorRegraPorArquivo) break;
            if (!m.Value.Contains("${") || !PareceSql.IsMatch(Regex.Replace(m.Value, @"\$\{[^}]*\}", " X "))) continue;
            if (LinhaEhComentario(aTexto, m.Index)) continue;
            Adicionar("SAST-SQL-INTERPOLADO", "SQL montado com template string (`...${x}...`)", "High",
                aCaminho, Linha(aTexto, m.Index), m.Value, PorQueSql,
                "Use a forma parametrizada do driver: mssql → request.input('id', id) + @id; pg → query('... $1', [id]); mysql2 → execute('... ?', [id]).");
            qtd++;
        }
    }

    // ============================================================
    // CONTROLLERS SEM [Authorize]
    // ============================================================

    private static readonly Regex AutorizacaoGlobal = new(
        @"FallbackPolicy\s*=|new\s+AuthorizeFilter\s*\(|MapControllers\s*\(\s*\)\s*\.\s*RequireAuthorization\s*\(", Op);

    private static readonly Regex ClasseController = new(
        @"(?<attrs>(?:^[ \t]*\[[^\]\r\n]*\][ \t]*\r?\n|^[ \t]*///.*\r?\n)*)^[ \t]*public\s+(?:sealed\s+|partial\s+)*class\s+(?<nome>\w+)(?:\s*\([^)]*\))?\s*:\s*(?:ControllerBase|Controller|ApiController)\b",
        Op | RegexOptions.Multiline);

    private static readonly Regex AcaoHttp = new(@"\[Http(?:Get|Post|Put|Delete|Patch)\b", Op);
    private static readonly Regex MarcaAutorizacao = new(@"\[(?:Authorize|AllowAnonymous)\b", Op);
    private static readonly Regex NomeAnonimoEsperado = new(@"Auth|Login|Logon|Token|Health|Status|Ping|Conta|Account|Public|Publico", Op);

    private void ControllersSemAutorizacao(string aCaminho, string aTexto)
    {
        var classes = ClasseController.Matches(aTexto).ToList();
        for (var i = 0; i < classes.Count; i++)
        {
            var m = classes[i];
            var nome = m.Groups["nome"].Value;
            var attrs = m.Groups["attrs"].Value;
            var fim = i + 1 < classes.Count ? classes[i + 1].Index : aTexto.Length;
            var corpo = aTexto[(m.Index + m.Length)..fim];

            if (Regex.IsMatch(attrs, @"\[AllowAnonymous\b"))
            {
                if (!NomeAnonimoEsperado.IsMatch(nome))
                    _achados.Add(Achado("SAST-ANONIMO", $"Controller inteiro liberado sem login ([AllowAnonymous] em {nome})", "Medium",
                        aCaminho, Linha(aTexto, m.Index), $"[AllowAnonymous] class {nome}",
                        "Com [AllowAnonymous] na classe, toda ação nova que alguém criar nesse controller já nasce pública.",
                        "Tire o [AllowAnonymous] da classe e coloque só nas ações que realmente precisam ser públicas."));
                continue;
            }
            if (Regex.IsMatch(attrs, @"\[Authorize\b") || NomeAnonimoEsperado.IsMatch(nome)) continue;

            var acoes = AcaoHttp.Matches(corpo).Count;
            if (acoes == 0) continue;
            var protegidas = ContarAcoesMarcadas(corpo);
            var abertas = acoes - protegidas;
            if (abertas <= 0) continue;

            _semAutorizacao.Add(Achado("SAST-SEMAUTH", $"Controller sem [Authorize]: {abertas} de {acoes} ação(ões) sem exigir login ({nome})", "High",
                aCaminho, Linha(aTexto, m.Index), $"class {nome} — {abertas} ação(ões) sem [Authorize]/[AllowAnonymous]",
                "Sem [Authorize] (e sem política global no Program.cs), essas rotas respondem para qualquer pessoa na internet, sem token.",
                "Coloque [Authorize] na classe do controller (e [AllowAnonymous] só nas exceções), ou configure uma política global: " +
                "builder.Services.AddAuthorization(o => o.FallbackPolicy = new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build())."));
        }
    }

    /// Ações com [Authorize]/[AllowAnonymous] no mesmo bloco de atributos do [HttpX] (linhas de atributo acima e abaixo).
    internal static int ContarAcoesMarcadas(string aCorpo)
    {
        var linhas = aCorpo.Split('\n');
        static bool EhAtributo(string l)
        {
            var t = l.Trim();
            return t.StartsWith('[') || t.StartsWith("///") || t.Length == 0;
        }

        var n = 0;
        for (var i = 0; i < linhas.Length; i++)
        {
            if (!AcaoHttp.IsMatch(linhas[i])) continue;
            var ini = i;
            while (ini > 0 && EhAtributo(linhas[ini - 1]) && !AcaoHttp.IsMatch(linhas[ini - 1])) ini--;
            var fim = i;
            while (fim + 1 < linhas.Length && EhAtributo(linhas[fim + 1]) && !AcaoHttp.IsMatch(linhas[fim + 1])) fim++;
            var bloco = string.Join('\n', linhas[ini..(fim + 1)]);
            if (MarcaAutorizacao.IsMatch(bloco)) n++;
        }
        return n;
    }

    // ============================================================
    // RECURSOS QUE SÓ PODEM LIGAR EM DEVELOPMENT
    // ============================================================

    private void ForaDeDevelopment(string aCaminho, string[] aLinhas)
    {
        for (var i = 0; i < aLinhas.Length; i++)
        {
            var linha = aLinhas[i];
            if (EhComentario(linha)) continue;
            var codigo = SemTextos(linha);
            var dev = codigo.Contains("UseDeveloperExceptionPage(");
            var swagger = codigo.Contains("UseSwaggerUI(") || Regex.IsMatch(codigo, @"\bUseSwagger\(");
            if (!dev && !swagger) continue;

            // Procura um if (IsDevelopment()) nas linhas anteriores dentro do mesmo bloco
            var protegido = false;
            for (var j = i; j >= Math.Max(0, i - 6); j--)
            {
                if (aLinhas[j].Contains("IsDevelopment()") || aLinhas[j].Contains("IsEnvironment(")) { protegido = true; break; }
                if (j < i && aLinhas[j].TrimEnd().EndsWith('}')) break;
            }
            if (protegido) continue;

            if (dev)
                Adicionar("SAST-DEVEXCEPTION", "Página de erro detalhada ligada sem checar o ambiente", "Medium", aCaminho, i + 1, linha,
                    "UseDeveloperExceptionPage mostra stack trace, SQL e caminhos do servidor para qualquer visitante quando algo falha.",
                    "Envolva em if (app.Environment.IsDevelopment()) { ... } e use app.UseExceptionHandler(\"/erro\") no resto.");
            else
                Adicionar("SAST-SWAGGER", "Swagger ligado sem checar o ambiente", "Low", aCaminho, i + 1, linha,
                    "O Swagger publica o mapa completo da API (rotas, parâmetros, modelos) — um roteiro pronto para quem quer atacar.",
                    "Ligue só em Development: if (app.Environment.IsDevelopment()) { app.UseSwagger(); app.UseSwaggerUI(); }");
        }
    }

    // ============================================================
    // REGRAS DE LINHA
    // ============================================================

    private sealed record RegraLinha(
        string Codigo, string Titulo, string Severidade, Regex Padrao, string PorQue, string ComoCorrigir,
        bool SoCSharp = false, bool SoJs = false, Func<string, string, bool>? Condicao = null,
        bool TextoCru = false); // TextoCru: a regra depende do conteúdo das strings

    private static readonly Regex Sensivel = new(@"(?i)senha|password|passwd|\bpwd\b|token|secret|segredo|otp|codigo.?verifica|reset", Op);

    private static readonly IReadOnlyList<RegraLinha> RegrasLinha =
    [
        new("SAST-CORS-QUALQUER", "CORS aceita qualquer origem junto com cookies/credenciais", "High",
            new(@"SetIsOriginAllowed\s*\(\s*(?:_|\w+)\s*=>\s*true\s*\)", Op),
            "Qualquer site que o usuário logado visitar consegue chamar a API em nome dele e ler as respostas.",
            "Liste as origens permitidas: policy.WithOrigins(\"https://app.empresa.com.br\").", SoCSharp: true),

        new("SAST-CORS-ABERTO", "CORS liberado para qualquer origem (AllowAnyOrigin)", "Low",
            new(@"\.AllowAnyOrigin\s*\(\s*\)", Op),
            "Qualquer site consegue chamar a API pelo navegador. Para API pública sem login tudo bem; com dados de usuário não.",
            "Use WithOrigins com a lista de domínios do front.", SoCSharp: true),

        new("SAST-JWT-ASSINATURA", "Token JWT aceito sem validar a assinatura", "Critical",
            new(@"\b(?:ValidateIssuerSigningKey|RequireSignedTokens)\s*=\s*false\b|SignatureValidator\s*=", Op),
            "Sem validar a assinatura, qualquer pessoa monta um token com papel 'Admin' e a API aceita.",
            "Deixe ValidateIssuerSigningKey = true e RequireSignedTokens = true, com IssuerSigningKey configurada.", SoCSharp: true),

        new("SAST-JWT-VALIDADE", "Token JWT aceito vencido (ValidateLifetime = false)", "High",
            new(@"\bValidateLifetime\s*=\s*false\b", Op),
            "Um token vazado (log, print, máquina de ex-funcionário) continua valendo para sempre.",
            "Use ValidateLifetime = true e expiração curta (minutos/horas) com refresh token.", SoCSharp: true),

        new("SAST-JWT-EMISSOR", "Token JWT sem validar emissor/audiência", "Low",
            new(@"\bValidate(?:Issuer|Audience)\s*=\s*false\b", Op),
            "Tokens emitidos para outro sistema (que use a mesma chave) passam a valer neste.",
            "Valide Issuer e Audience com os valores deste sistema.", SoCSharp: true),

        new("SAST-DESSERIALIZACAO", "Desserialização insegura (permite escolher o tipo do objeto)", "High",
            new(@"TypeNameHandling\.(?:All|Auto|Objects|Arrays)\b|\bnew\s+BinaryFormatter\s*\(|\bNetDataContractSerializer\b|SimpleTypeResolver\s*\(", Op),
            "O JSON/binário enviado pode pedir para criar qualquer classe do .NET — há cadeias conhecidas que executam comandos no servidor.",
            "Use TypeNameHandling.None (padrão) ou System.Text.Json. Nunca use BinaryFormatter (removido no .NET 9).", SoCSharp: true),

        new("SAST-COMANDO", "Comando do sistema montado com valores", "Medium",
            new(@"Process\.Start\s*\(\s*\$""|\bArguments\s*=\s*\$""|Process\.Start\s*\(\s*""(?:cmd|powershell|pwsh|bash|sh)(?:\.exe)?""\s*,\s*\$?""[^""]*""\s*\+", Op),
            "Se algum valor vier do usuário, ele encadeia outro comando (& del, ; rm...) e executa no servidor com a conta do IIS.",
            "Use ProcessStartInfo.ArgumentList.Add(valor) (cada argumento separado, sem shell) e valide o valor contra uma lista fixa.", SoCSharp: true, TextoCru: true),

        new("SAST-CAMINHO", "Caminho de arquivo montado com valor recebido", "Medium",
            new(@"(?i)\bFile\.(?:ReadAll\w+|Open\w*|Delete|WriteAll\w+|Copy|Move)\s*\(\s*(?:Path\.Combine\s*\([^)]*\b(?:dto|request|req|nome|filename|fileName|arquivo|caminho|path)\b|\$""[^""]*\{)", Op),
            "Com '..\\' no nome, o usuário lê ou sobrescreve qualquer arquivo do servidor (appsettings, web.config).",
            "Use Path.GetFileName(nome) e depois confira: Path.GetFullPath(final).StartsWith(pastaPermitida).", SoCSharp: true, TextoCru: true),

        new("SAST-HASH-SENHA", "Senha guardada com hash fraco (MD5/SHA1/SHA256 sem custo)", "High",
            new(@"\b(?:MD5|SHA1|SHA256)(?:\.Create\s*\(|\.HashData\s*\(|CryptoServiceProvider)", Op),
            "MD5/SHA são rápidos demais: um vazamento da tabela de usuários vira senhas em claro em minutos (placa de vídeo, tabelas prontas).",
            "Use BCrypt.Net (BCrypt.HashPassword / Verify), PBKDF2 (Rfc2898DeriveBytes.Pbkdf2 com 600 mil iterações) ou Argon2.",
            SoCSharp: true, Condicao: (l, _) => Regex.IsMatch(l, "(?i)senha|password|passwd|pwd")),

        new("SAST-RANDOM", "Valor de segurança gerado com Random (previsível)", "Medium",
            new(@"\bnew\s+Random\s*\(|Random\.Shared\.", Op),
            "System.Random é previsível: token, código de verificação ou senha provisória gerados com ele podem ser adivinhados.",
            "Use RandomNumberGenerator.GetInt32 / RandomNumberGenerator.GetBytes.",
            SoCSharp: true, Condicao: (l, _) => Sensivel.IsMatch(l)),

        new("SAST-LOG-SENHA", "Senha ou token escrito no log", "Medium",
            new(@"(?i)\b(?:_?logger|log|aLogger)\.(?:Log\w*|Information|Warning|Error|Debug)\s*\(.*\b(?:senha|password|token|secret)\b", Op),
            "Log costuma ir para arquivo, banco ou ferramenta externa e é lido por mais gente do que o banco de usuários.",
            "Nunca registre senha/token; registre só o usuário e o resultado (sucesso/falha).", SoCSharp: true),

        new("SAST-COOKIE", "Cookie de sessão sem proteção (HttpOnly/Secure desligado)", "Medium",
            new(@"\bHttpOnly\s*=\s*false\b|CookieSecurePolicy\.None\b|\bSecure\s*=\s*false\b", Op),
            "Sem HttpOnly, um XSS rouba a sessão; sem Secure, o cookie trafega em HTTP aberto.",
            "Use HttpOnly = true, SecurePolicy = CookieSecurePolicy.Always e SameSite = Lax/Strict.", SoCSharp: true),

        new("SAST-TLS-IGNORADO", "Certificado HTTPS não é validado", "Low",
            new(@"ServerCertificateCustomValidationCallback\s*=.*=>\s*true|DangerousAcceptAnyServerCertificateValidator|ServicePointManager\.ServerCertificateValidationCallback", Op),
            "Quem estiver no meio da rede (Wi-Fi, proxy) lê e altera a comunicação com o outro sistema, inclusive senhas.",
            "Remova o callback. Se o servidor usa certificado interno, instale a CA interna na máquina em vez de desligar a validação.", SoCSharp: true),

        new("SAST-HTML-RAW", "HTML sem escape na view (Html.Raw)", "Medium",
            new(@"@?Html\.Raw\s*\(", Op),
            "Se o conteúdo vier do usuário (nome, comentário, descrição), um <script> gravado roda no navegador de quem abrir a tela (XSS).",
            "Exiba com @valor (que escapa). Se precisa de HTML, limpe com HtmlSanitizer antes.", SoCSharp: true),

        new("SAST-XSS", "HTML inserido direto na página (risco de XSS)", "Medium",
            new(@"dangerouslySetInnerHTML|\.innerHTML\s*=(?!=)|\.outerHTML\s*=(?!=)|\bv-html\s*=|document\.write\s*\(|insertAdjacentHTML\s*\(", Op),
            "Se o texto vier do usuário ou da API, um <img onerror=...> rouba o token do localStorage de quem abrir a tela.",
            "Renderize como texto ({valor} no React, textContent no DOM). Se precisa de HTML, passe por DOMPurify.sanitize antes.", SoJs: true),

        new("SAST-EVAL", "Código executado a partir de texto (eval/new Function)", "Medium",
            new(@"(?<![\w.])eval\s*\(|\bnew\s+Function\s*\(|set(?:Timeout|Interval)\s*\(\s*[""'`]", Op),
            "Texto vindo de fora vira código rodando no navegador com a sessão do usuário.",
            "Use JSON.parse para dados e funções normais no lugar de texto com código.", SoJs: true, TextoCru: true),

        new("SAST-TOKEN-STORAGE", "Token de sessão guardado no localStorage", "Low",
            new(@"localStorage\.setItem\s*\(\s*[""'`][^""'`]*(?:token|jwt|auth|sessao|session)[^""'`]*[""'`]", RegexOptions.IgnoreCase | Op),
            "Qualquer XSS lê o localStorage e leva o token embora; ele vale até expirar.",
            "Prefira cookie HttpOnly + SameSite emitido pela API. Se mantiver no storage, use expiração curta e trate XSS com rigor.", SoJs: true, TextoCru: true),
    ];

    // ============================================================
    // APOIO
    // ============================================================

    private static bool EhComentario(string aLinha)
    {
        var t = aLinha.TrimStart();
        return t.StartsWith("//") || t.StartsWith("*") || t.StartsWith("/*") || t.StartsWith("@*");
    }

    private static bool LinhaEhComentario(string aTexto, int aIndice)
    {
        var ini = aTexto.LastIndexOf('\n', Math.Max(0, aIndice - 1)) + 1;
        return EhComentario(aTexto[ini..aIndice]);
    }

    private static int Linha(string aTexto, int aIndice)
    {
        var n = 1;
        for (var i = 0; i < aIndice && i < aTexto.Length; i++) if (aTexto[i] == '\n') n++;
        return n;
    }

    private static string LinhaInteira(string aTexto, int aIndice)
    {
        var ini = aTexto.LastIndexOf('\n', Math.Max(0, aIndice - 1)) + 1;
        var fim = aTexto.IndexOf('\n', aIndice);
        return aTexto[ini..(fim < 0 ? aTexto.Length : fim)];
    }

    private void Adicionar(string aCodigo, string aTitulo, string aSeveridade, string aCaminho, int aLinha,
        string aTrecho, string aPorQue, string aComoCorrigir) =>
        _achados.Add(Achado(aCodigo, aTitulo, aSeveridade, aCaminho, aLinha, aTrecho, aPorQue, aComoCorrigir));

    private static AchadoArquivo Achado(string aCodigo, string aTitulo, string aSeveridade, string aCaminho, int aLinha,
        string aTrecho, string aPorQue, string aComoCorrigir) => new()
    {
        Frente = "Codigo",
        RegraCodigo = aCodigo,
        Titulo = aTitulo,
        Local = $"{aCaminho}:{aLinha}",
        Severidade = aSeveridade,
        Evidencia = Mascara.Truncar(Regex.Replace(aTrecho.Trim(), @"\s+", " "), 400),
        PorQue = aPorQue,
        ComoCorrigir = aComoCorrigir,
    };
}
