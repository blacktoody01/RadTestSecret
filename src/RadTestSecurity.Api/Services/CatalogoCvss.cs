namespace RadTestSecurity.Api.Services;

// ============================================================
// CVSS v3.1 — CÁLCULO DO SCORE BASE (função pura, testável)
// ============================================================
// Implementa a fórmula oficial do CVSS v3.1 (FIRST.org) a partir do
// vetor base. Não lança exceção: um vetor incompleto/malformado cai
// para métricas seguras e devolve um número, nunca quebra.

public static class CvssV31
{
    /// <summary>Score base CVSS v3.1 (0.0–10.0) a partir do vetor, ex.: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".</summary>
    public static double Score(string? aVetor)
    {
        var m = Parse(aVetor);

        var scopeChanged = m.GetValueOrDefault("S", "U") == "C";

        double av = m.GetValueOrDefault("AV", "N") switch
        { "N" => 0.85, "A" => 0.62, "L" => 0.55, "P" => 0.20, _ => 0.85 };
        double ac = m.GetValueOrDefault("AC", "L") switch
        { "L" => 0.77, "H" => 0.44, _ => 0.77 };
        double pr = m.GetValueOrDefault("PR", "N") switch
        {
            "N" => 0.85,
            "L" => scopeChanged ? 0.68 : 0.62,
            "H" => scopeChanged ? 0.50 : 0.27,
            _ => 0.85,
        };
        double ui = m.GetValueOrDefault("UI", "N") switch
        { "N" => 0.85, "R" => 0.62, _ => 0.85 };

        double c = Impacto(m.GetValueOrDefault("C", "N"));
        double i = Impacto(m.GetValueOrDefault("I", "N"));
        double a = Impacto(m.GetValueOrDefault("A", "N"));

        var iss = 1 - ((1 - c) * (1 - i) * (1 - a));

        var impacto = scopeChanged
            ? 7.52 * (iss - 0.029) - 3.25 * Math.Pow(iss - 0.02, 15)
            : 6.42 * iss;

        if (impacto <= 0) return 0.0;

        var exploitabilidade = 8.22 * av * ac * pr * ui;

        var baseScore = scopeChanged
            ? 1.08 * (impacto + exploitabilidade)
            : impacto + exploitabilidade;

        return Roundup(Math.Min(baseScore, 10.0));
    }

    private static double Impacto(string aValor) => aValor switch
    { "H" => 0.56, "L" => 0.22, "N" => 0.0, _ => 0.0 };

    /// <summary>Roundup oficial do CVSS 3.1: menor número com 1 casa decimal &gt;= entrada (sem erro de ponto flutuante).</summary>
    private static double Roundup(double aInput)
    {
        var intInput = (int)Math.Round(aInput * 100000, MidpointRounding.AwayFromZero);
        return intInput % 10000 == 0
            ? intInput / 100000.0
            : (Math.Floor(intInput / 10000.0) + 1) / 10.0;
    }

    private static Dictionary<string, string> Parse(string? aVetor)
    {
        var mapa = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(aVetor)) return mapa;

        foreach (var parte in aVetor.Split('/', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var kv = parte.Split(':', 2);
            if (kv.Length != 2) continue;
            var chave = kv[0].Trim();
            if (chave.Equals("CVSS", StringComparison.OrdinalIgnoreCase)) continue; // "CVSS:3.1"
            mapa[chave] = kv[1].Trim().ToUpperInvariant();
        }
        return mapa;
    }
}

// ============================================================
// CATÁLOGO CVSS / CWE / REMEDIAÇÃO
// ============================================================

/// <summary>Entrada curada do catálogo. O score e a severidade são derivados do vetor (nunca armazenados soltos).</summary>
public record EntradaCvss(string Titulo, string Vetor, string Cwe, string Remediacao, string Referencia)
{
    public double Score => CvssV31.Score(Vetor);
    public string Severidade => CatalogoCvss.Severidade(Score);
}

/// <summary>Classificação final de um achado, pronta para virar <c>AchadoDto</c>.</summary>
public record ClassificacaoCvss(
    string Vetor,
    double Score,
    string Severidade,
    string Cwe,
    string Remediacao,
    string Referencia);

/// <summary>
/// Mapeia códigos de controle (HTTP-*, API-*, FRT-*, CFG-*), tipos de prova da Validação e
/// categorias de SQLi para vetor CVSS v3.1, CWE e remediação. Para o que não conhece, deriva
/// a classificação da severidade/impacto informado — nunca quebra.
/// </summary>
public static class CatalogoCvss
{
    private const string RemediacaoGenerica =
        "Reveja o controle correspondente e aplique a correção indicada pela ferramenta. " +
        "Consulte o OWASP Top 10 e a CWE associada para o padrão de correção.";

    private const string RefOwaspTopo = "OWASP Top 10 2021";

    // --- Severidade qualitativa (vocabulário do projeto: Info em vez de None) ---

    public static string Severidade(double aScore) =>
        aScore <= 0.0 ? "Info"
        : aScore < 4.0 ? "Low"
        : aScore < 7.0 ? "Medium"
        : aScore < 9.0 ? "High"
        : "Critical";

    public static string NormalizarSeveridade(string? aValor) => (aValor ?? "").Trim().ToLowerInvariant() switch
    {
        "critical" or "crítico" or "critico" => "Critical",
        "high" or "alto" or "alta" => "High",
        "medium" or "médio" or "medio" or "média" or "media" => "Medium",
        "low" or "baixo" or "baixa" => "Low",
        "info" or "informational" or "informativo" or "none" or "nenhum" or "" => "Info",
        _ => "Medium",
    };

    /// <summary>Vetor representativo para uma severidade (usado quando não há vetor curado).</summary>
    public static string VetorDeSeveridade(string? aSeveridade) => NormalizarSeveridade(aSeveridade) switch
    {
        "Critical" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", // 9.1
        "High" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",     // 7.5
        "Medium" => "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",   // 5.3
        "Low" => "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",      // 3.1
        _ => "CVSS:3.1/AV:N/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N",          // 0.0
    };

    public static double ScoreDeSeveridade(string? aSeveridade) => CvssV31.Score(VetorDeSeveridade(aSeveridade));

    // --- Lookups curados ---

    public static EntradaCvss? PorControle(string? aCodigo) =>
        aCodigo != null && _controles.TryGetValue(aCodigo.Trim(), out var e) ? e : null;

    public static EntradaCvss? PorTipoProva(string? aTipoProva) =>
        aTipoProva != null && _tiposProva.TryGetValue(aTipoProva.Trim(), out var e) ? e : null;

    /// <summary>Toda injeção SQL confirmada é CWE-89 crítica; a categoria só muda o título.</summary>
    public static EntradaCvss PorCategoriaSqli(string? aCategoria) => new(
        $"SQL Injection ({(string.IsNullOrWhiteSpace(aCategoria) ? "genérica" : aCategoria)})",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CWE-89",
        "Use consultas parametrizadas / ORM com binding; nunca concatene entrada do usuário em SQL. " +
        "Valide e restrinja os privilégios da conta de banco usada pela aplicação.",
        "OWASP A03:2021 Injection");

    // --- Classificação (pura, usada pelo LaudoService; sempre devolve algo) ---

    /// <summary>Controle de checkagem. Status "Aviso" rebaixa para Low (menor confiança), mantendo CWE/remediação do catálogo.</summary>
    public static ClassificacaoCvss ClassificarControle(string aCodigo, string? aStatus, string? aSeveridadePlaybook, string? aRecomendacao)
    {
        var aviso = string.Equals(aStatus, "Aviso", StringComparison.OrdinalIgnoreCase);
        var entrada = PorControle(aCodigo);

        if (entrada != null)
        {
            if (!aviso)
                return new(entrada.Vetor, entrada.Score, entrada.Severidade, entrada.Cwe, entrada.Remediacao, entrada.Referencia);

            var vetorAviso = VetorDeSeveridade("Low");
            return new(vetorAviso, CvssV31.Score(vetorAviso), "Low", entrada.Cwe, entrada.Remediacao, entrada.Referencia);
        }

        // Controle desconhecido (ex.: adicionado por outra frente): deriva da severidade do playbook / status.
        var sev = aviso ? "Low" : NormalizarSeveridade(aSeveridadePlaybook ?? "Medium");
        return PorSeveridade(sev, cwe: null, referencia: null, remediacao: aRecomendacao);
    }

    /// <summary>Tipo de prova da Validação. A severidade honra o Impacto do worker (contexto: dado público x pessoal).</summary>
    public static ClassificacaoCvss ClassificarTipoProva(string aTipoProva, string? aImpacto, string? aRecomendacao)
    {
        var sev = NormalizarSeveridade(aImpacto);
        var entrada = PorTipoProva(aTipoProva);

        if (entrada != null)
        {
            // Mantém o vetor curado quando a severidade bate; senão escala para a severidade do contexto.
            var (vetor, score) = entrada.Severidade == sev
                ? (entrada.Vetor, entrada.Score)
                : (VetorDeSeveridade(sev), ScoreDeSeveridade(sev));
            return new(vetor, score, sev, entrada.Cwe, entrada.Remediacao, entrada.Referencia);
        }

        return PorSeveridade(sev, cwe: null, referencia: null, remediacao: aRecomendacao);
    }

    public static ClassificacaoCvss ClassificarSqli(string? aCategoria)
    {
        var e = PorCategoriaSqli(aCategoria);
        return new(e.Vetor, e.Score, e.Severidade, e.Cwe, e.Remediacao, e.Referencia);
    }

    /// <summary>Fallback geral por severidade (DAST, Arquivos e códigos/tipos desconhecidos).</summary>
    public static ClassificacaoCvss PorSeveridade(string? aSeveridade, string? cwe, string? referencia, string? remediacao)
    {
        var sev = NormalizarSeveridade(aSeveridade);
        var vetor = VetorDeSeveridade(sev);
        return new(
            vetor,
            CvssV31.Score(vetor),
            sev,
            string.IsNullOrWhiteSpace(cwe) ? "N/D" : cwe!.Trim(),
            string.IsNullOrWhiteSpace(remediacao) ? RemediacaoGenerica : remediacao!.Trim(),
            string.IsNullOrWhiteSpace(referencia) ? RefOwaspTopo : referencia!.Trim());
    }

    // ============================================================
    // TABELAS
    // ============================================================

    private static readonly Dictionary<string, EntradaCvss> _controles = new(StringComparer.OrdinalIgnoreCase)
    {
        // --- HTTP ---
        ["HTTP-01"] = new("HTTPS obrigatório",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-319",
            "Force TLS no IIS/host e redirecione todo HTTP para HTTPS; nunca sirva a aplicação em texto claro.",
            "OWASP A02:2021 Cryptographic Failures"),
        ["HTTP-02"] = new("Certificado TLS válido",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-295",
            "Renove o certificado TLS, use uma CA confiável e configure a cadeia completa; monitore a validade.",
            "OWASP A02:2021 Cryptographic Failures"),
        ["HTTP-03"] = new("Redirect HTTP→HTTPS",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", "CWE-319",
            "Configure o redirecionamento 301 de HTTP para HTTPS no host (web.config / middleware) e ative HSTS.",
            "OWASP A05:2021 Security Misconfiguration"),
        ["HTTP-04"] = new("X-Content-Type-Options",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", "CWE-693",
            "Adicione o header 'X-Content-Type-Options: nosniff' em todas as respostas.",
            "OWASP A05:2021 Security Misconfiguration"),
        ["HTTP-05"] = new("X-Frame-Options / frame-ancestors (clickjacking)",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N", "CWE-1021",
            "Defina 'X-Frame-Options: DENY' ou CSP 'frame-ancestors \\'self\\'' para impedir enquadramento (clickjacking).",
            "OWASP A05:2021 Security Misconfiguration"),
        ["HTTP-06"] = new("Referrer-Policy",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", "CWE-200",
            "Adicione 'Referrer-Policy: strict-origin-when-cross-origin' para não vazar URLs internas no Referer.",
            "OWASP A05:2021 Security Misconfiguration"),
        ["HTTP-07"] = new("Content-Security-Policy",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "CWE-1021",
            "Implemente uma CSP restritiva; evite 'unsafe-inline' em script-src (use nonces/hashes).",
            "OWASP A05:2021 Security Misconfiguration"),
        ["HTTP-08"] = new("HSTS (Strict-Transport-Security)",
            "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-319",
            "Adicione 'Strict-Transport-Security: max-age=31536000; includeSubDomains' em ambientes não-Dev.",
            "OWASP A05:2021 Security Misconfiguration"),
        ["HTTP-09"] = new("Stack não exposto (X-Powered-By / Server)",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-200",
            "Remova X-Powered-By e suprima o header Server no host para não revelar a stack.",
            "OWASP A05:2021 Security Misconfiguration"),
        ["HTTP-10"] = new("CORS seguro",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N", "CWE-942",
            "Restrinja as origens permitidas; nunca combine 'Access-Control-Allow-Origin: *' com credenciais.",
            "OWASP A05:2021 Security Misconfiguration"),

        // --- API ---
        ["API-01"] = new("Health endpoint anônimo",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-200",
            "Garanta que /health responda 200 anônimo sem revelar dados internos de infraestrutura.",
            "OWASP A05:2021 Security Misconfiguration"),
        ["API-02"] = new("Rotas de negócio exigem JWT",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CWE-306",
            "Aplique [Authorize] nas rotas de negócio e valide o JWT no middleware; nenhuma rota de dados sem token.",
            "OWASP A01:2021 Broken Access Control"),
        ["API-03"] = new("Token inválido retorna 401",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CWE-347",
            "Valide a assinatura do JWT (ValidateIssuerSigningKey = true) e nunca aceite alg=none.",
            "OWASP A07:2021 Identification and Authentication Failures"),
        ["API-04"] = new("Método não permitido → 405",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-755",
            "Declare métodos explicitamente ([HttpGet] etc.) e trate exceções: método inválido deve dar 405, não 500.",
            "OWASP A05:2021 Security Misconfiguration"),
        ["API-05"] = new("Body inválido retorna 400 sem stack trace",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-209",
            "Use UseExceptionHandler e nunca retorne detalhes de exceção/stack trace em respostas de erro.",
            "OWASP A05:2021 Security Misconfiguration"),
        ["API-06"] = new("Rate limit ativo",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", "CWE-307",
            "Aplique rate limiting por IP/usuário (ex.: AddRateLimiter) na rota de login e endpoints sensíveis.",
            "OWASP A07:2021 Identification and Authentication Failures"),
        ["API-07"] = new("Path traversal rejeitado",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-22",
            "Nunca monte caminho de arquivo com entrada do usuário; use Path.GetFullPath e confira se continua na pasta permitida.",
            "OWASP A01:2021 Broken Access Control"),

        // --- FRONT ---
        ["FRT-01"] = new("Páginas autenticadas redirecionam para login",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-862",
            "Configure guarda de rota no front e autorização no servidor; páginas de dados não podem abrir sem sessão.",
            "OWASP A01:2021 Broken Access Control"),
        ["FRT-02"] = new("Token não persistido em localStorage",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:H/I:N/A:N", "CWE-522",
            "Guarde o JWT em sessionStorage ou cookie httpOnly; nunca em localStorage (exposto a XSS).",
            "OWASP A07:2021 Identification and Authentication Failures"),
        ["FRT-03"] = new("Cache de assets estáticos",
            "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:L/I:N/A:N", "CWE-525",
            "Configure Cache-Control adequado (public, max-age, immutable) para assets versionados.",
            "OWASP A05:2021 Security Misconfiguration"),
        ["FRT-04"] = new("Login sem enumeração de usuário",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-204",
            "Devolva sempre o mesmo status e mensagem genérica para credenciais inválidas (não revele se o usuário existe).",
            "OWASP A07:2021 Identification and Authentication Failures"),
        ["FRT-05"] = new("Front retorna HTML (não JSON)",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-756",
            "Garanta que o host sirva o front (wwwroot) na raiz e não redirecione para a API.",
            "OWASP A05:2021 Security Misconfiguration"),
        ["FRT-06"] = new("Front não servido em modo dev (Vite)",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-540",
            "Publique o build estático (vite build → dist/) servido pelo host; nunca use 'npm run dev'. " +
            "Bloqueie /src, /@vite, /@react-refresh e /package.json.",
            "OWASP A05:2021 Security Misconfiguration"),

        // --- CONFIG ---
        ["CFG-01"] = new("Pool IIS isolado (checklist)",
            "CVSS:3.1/AV:L/AC:H/PR:H/UI:N/S:U/C:L/I:L/A:N", "CWE-250",
            "Use pool dedicado (não DefaultAppPool), 32-bit desativado e identity de serviço com menor privilégio.",
            "OWASP A05:2021 Security Misconfiguration"),
        ["CFG-02"] = new("appsettings.json não exposto",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-538",
            "Bloqueie *.json e *.config no host (requestFiltering); mantenha segredos fora de arquivos servíveis.",
            "OWASP A05:2021 Security Misconfiguration"),
        ["CFG-03"] = new("Swagger não exposto em produção",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-200",
            "Desabilite Swagger fora de Dev: só registre UseSwagger quando app.Environment.IsDevelopment().",
            "OWASP A05:2021 Security Misconfiguration"),
        ["CFG-04"] = new("Middleware do Next.js não é contornável (CVE-2025-29927)",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CWE-285",
            "Atualize o Next.js (14.2.25+ / 15.2.3+); não dependa só do middleware para autorizar (valide na página e nas rotas de API) " +
            "e bloqueie o cabeçalho x-middleware-subrequest na borda.",
            "CVE-2025-29927 / OWASP A01:2021 Broken Access Control"),
    };

    private static readonly Dictionary<string, EntradaCvss> _tiposProva = new(StringComparer.OrdinalIgnoreCase)
    {
        ["LeituraSemAuth"] = new("Leitura de dados sem autenticação",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-306",
            "Exija autenticação e autorização na rota; nenhum dado sensível deve ser lido sem sessão válida.",
            "OWASP A01:2021 Broken Access Control"),
        ["GravacaoSemAuth"] = new("Gravação de dados sem autenticação",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CWE-306",
            "Exija autenticação e autorização em operações de escrita; valide a sessão no servidor antes de gravar.",
            "OWASP A01:2021 Broken Access Control"),
        ["Exposicao"] = new("Recurso exposto sem autenticação",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "CWE-200",
            "Restrinja o acesso ao recurso exposto; remova endpoints/arquivos de diagnóstico de ambientes acessíveis.",
            "OWASP A05:2021 Security Misconfiguration"),
        ["IndicadorDast"] = new("Indicador de vulnerabilidade (DAST)",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", "CWE-200",
            "Investigue o indicador reportado pelo scanner e confirme/corrija a causa raiz.",
            "OWASP Top 10 2021"),
        ["JwtSegredoFraco"] = new("Segredo do JWT fraco / previsível",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "CWE-326",
            "Troque o segredo do JWT por uma chave aleatória de 256+ bits fora do código; rotacione e invalide tokens antigos.",
            "OWASP A02:2021 Cryptographic Failures"),
        ["JwtSemTls"] = new("JWT trafegado sem TLS",
            "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-319",
            "Force HTTPS em toda a aplicação; nunca transmita tokens de sessão por canal sem TLS.",
            "OWASP A02:2021 Cryptographic Failures"),
        ["IdorParametro"] = new("IDOR por parâmetro (referência direta)",
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "CWE-639",
            "Verifique a propriedade do recurso no servidor; não confie em IDs vindos do cliente para autorizar acesso.",
            "OWASP A01:2021 Broken Access Control"),
        ["VazamentoErro"] = new("Vazamento de informação por mensagem de erro",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-209",
            "Trate exceções de forma genérica; nunca retorne stack trace, SQL ou dados internos em respostas de erro.",
            "OWASP A05:2021 Security Misconfiguration"),
        ["TokenInvalido"] = new("Token inválido aceito",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "CWE-287",
            "Valide assinatura, emissor, audiência e expiração do token; recuse qualquer token não verificável.",
            "OWASP A07:2021 Identification and Authentication Failures"),
        ["AcessoCruzado"] = new("Acesso cruzado entre usuários (IDOR)",
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "CWE-639",
            "Garanta que cada usuário só acesse os próprios registros; aplique checagem de autorização por objeto.",
            "OWASP A01:2021 Broken Access Control"),
        ["ListagemCompartilhada"] = new("Isolamento multiempresa quebrado",
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", "CWE-639",
            "Filtre toda consulta pelo tenant/empresa do usuário autenticado; não devolva listagens globais compartilhadas.",
            "OWASP A01:2021 Broken Access Control"),
        ["Fuzzing"] = new("Falha exposta por fuzzing do contrato",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L", "CWE-20",
            "Valide e sanitize todas as entradas conforme o contrato; trate valores limítrofes/malformados sem erro 5xx.",
            "OWASP A03:2021 Injection"),

        // --- Tipos ainda não emitidos (prontos para quando outra frente os incluir) ---
        ["XssRefletido"] = new("Cross-Site Scripting refletido",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "CWE-79",
            "Escape a saída conforme o contexto (HTML/atributo/JS) e aplique CSP; nunca reflita entrada sem sanitização.",
            "OWASP A03:2021 Injection"),
        ["Ssti"] = new("Server-Side Template Injection",
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "CWE-1336",
            "Nunca renderize entrada do usuário como template; use templates estáticos com dados passados como contexto.",
            "OWASP A03:2021 Injection"),
        ["EscalonamentoPrivilegio"] = new("Escalonamento de privilégio",
            "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "CWE-269",
            "Aplique autorização por papel no servidor em cada ação sensível; não confie em papel/claim vindo do cliente.",
            "OWASP A01:2021 Broken Access Control"),
    };
}
