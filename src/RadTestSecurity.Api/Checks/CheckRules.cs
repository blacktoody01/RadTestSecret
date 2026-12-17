using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;
using RadTestSecurity.Api.Validacao;

namespace RadTestSecurity.Api.Checks;

// ============================================================
// INTERFACE BASE
// ============================================================

public enum StatusControle { Passou, Falhou, Aviso, Pulado }

public record ResultadoCheck(
    string ControleCodigo,
    string NomeControle,
    string Categoria,
    StatusControle Status,
    string? Detalhe = null,
    string? Evidencia = null,
    string? Recomendacao = null
);

public interface ICheckRule
{
    string Codigo { get; }
    string Nome { get; }
    string Categoria { get; }
    Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default);
}

// ============================================================
// CATEGORIA HTTP — 10 CONTROLES
// ============================================================

/// HTTP-01: HTTPS obrigatório
public class HttpsCheck : ICheckRule
{
    public string Codigo => "HTTP-01";
    public string Nome => "HTTPS obrigatório";
    public string Categoria => "Http";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        if (!aAlvo.UrlBase.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            // Em Dev, HTTP é aceitável (mesma política do HSTS e do Swagger): não entra no score.
            return aAlvo.Ambiente == "Dev"
                ? new(Codigo, Nome, Categoria, StatusControle.Pulado,
                    "HTTP aceitável em Dev. Em homologação e produção, use HTTPS.",
                    aAlvo.UrlBase,
                    "Configure TLS no IIS e redirecione HTTP para HTTPS antes de publicar.")
                : new(Codigo, Nome, Categoria, StatusControle.Aviso,
                    "URL cadastrada usa HTTP. Recomenda-se HTTPS.",
                    aAlvo.UrlBase,
                    "Configure TLS no IIS e redirecione HTTP para HTTPS.");

        try
        {
            var response = await aClient.GetAsync(aAlvo.UrlBase + aAlvo.HealthPath, aCt);
            return response.IsSuccessStatusCode
                ? new(Codigo, Nome, Categoria, StatusControle.Passou,
                    $"HTTPS respondeu {(int)response.StatusCode}.")
                : new(Codigo, Nome, Categoria, StatusControle.Aviso,
                    $"HTTPS configurado mas health retornou {(int)response.StatusCode}.",
                    $"Status: {(int)response.StatusCode}");
        }
        catch (HttpRequestException ex)
        {
            return new(Codigo, Nome, Categoria, StatusControle.Falhou,
                "Falha ao conectar via HTTPS.", ex.Message,
                "Verifique o certificado TLS e a configuração do IIS.");
        }
    }
}

/// HTTP-02: Certificado TLS válido
public class CertificadoCheck : ICheckRule
{
    public string Codigo => "HTTP-02";
    public string Nome => "Certificado TLS válido";
    public string Categoria => "Http";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        if (!aAlvo.UrlBase.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return new(Codigo, Nome, Categoria, StatusControle.Pulado, "URL não usa HTTPS.");

        try
        {
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (_, cert, _, errors) =>
                {
                    if (cert == null) throw new Exception("Sem certificado");
                    if (errors != SslPolicyErrors.None)
                        throw new Exception($"Erro TLS: {errors}");
                    var x509 = new X509Certificate2(cert.GetRawCertData());
                    if (x509.NotAfter < DateTime.UtcNow.AddDays(30))
                        throw new Exception($"Certificado expira em {x509.NotAfter:dd/MM/yyyy}");
                    return true;
                }
            };
            ProxySaida.AplicarEm(handler);
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
            await client.GetAsync(aAlvo.UrlBase + aAlvo.HealthPath, aCt);
            return new(Codigo, Nome, Categoria, StatusControle.Passou, "Certificado TLS válido e não expira em 30 dias.");
        }
        catch (Exception ex)
        {
            var isCritical = ex.Message.Contains("expira") || ex.Message.Contains("Erro TLS");
            return new(Codigo, Nome, Categoria, isCritical ? StatusControle.Falhou : StatusControle.Aviso,
                ex.Message, null, "Renove o certificado TLS ou configure um CA confiável.");
        }
    }
}

/// HTTP-03: Redirect HTTP→HTTPS
public class RedirectHttpCheck : ICheckRule
{
    public string Codigo => "HTTP-03";
    public string Nome => "Redirect HTTP→HTTPS";
    public string Categoria => "Http";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        if (!aAlvo.UrlBase.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return new(Codigo, Nome, Categoria, StatusControle.Pulado, "URL base não é HTTPS.");

        var httpUrl = aAlvo.UrlBase.Replace("https://", "http://");
        var handler = new HttpClientHandler { AllowAutoRedirect = false };
        ProxySaida.AplicarEm(handler);
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(10) };

        try
        {
            var response = await client.GetAsync(httpUrl + aAlvo.HealthPath, aCt);
            if (response.StatusCode is System.Net.HttpStatusCode.MovedPermanently
                or System.Net.HttpStatusCode.Found
                or System.Net.HttpStatusCode.PermanentRedirect)
            {
                var location = response.Headers.Location?.ToString() ?? "";
                return location.StartsWith("https://")
                    ? new(Codigo, Nome, Categoria, StatusControle.Passou,
                        $"HTTP redireciona {(int)response.StatusCode} para HTTPS.", location)
                    : new(Codigo, Nome, Categoria, StatusControle.Aviso,
                        "Redireciona, mas destino não é HTTPS.", location,
                        "Confirme que o redirect aponta para https://");
            }
            return new(Codigo, Nome, Categoria, StatusControle.Aviso,
                $"HTTP não redireciona (status {(int)response.StatusCode}).",
                null, "Configure HTTPS Redirect no IIS (web.config ou HSTS).");
        }
        catch
        {
            return new(Codigo, Nome, Categoria, StatusControle.Aviso,
                "Porta HTTP não respondeu — pode estar fechada (aceitável se não existe HTTP).");
        }
    }
}

/// HTTP-04: X-Content-Type-Options
public class XContentTypeOptionsCheck : ICheckRule
{
    public string Codigo => "HTTP-04";
    public string Nome => "X-Content-Type-Options";
    public string Categoria => "Http";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        var response = await aClient.GetAsync(aAlvo.UrlBase + aAlvo.HealthPath, aCt);
        var header = response.Headers.TryGetValues("X-Content-Type-Options", out var vals)
            ? string.Join(",", vals) : null;

        return header?.Contains("nosniff", StringComparison.OrdinalIgnoreCase) == true
            ? new(Codigo, Nome, Categoria, StatusControle.Passou, "Header presente: nosniff.", header)
            : new(Codigo, Nome, Categoria, StatusControle.Falhou,
                "Header X-Content-Type-Options ausente ou incorreto.",
                header ?? "(ausente)",
                "Adicione: X-Content-Type-Options: nosniff no web.config ou middleware.");
    }
}

/// HTTP-05: X-Frame-Options / frame-ancestors
public class XFrameOptionsCheck : ICheckRule
{
    public string Codigo => "HTTP-05";
    public string Nome => "X-Frame-Options / frame-ancestors";
    public string Categoria => "Http";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        var response = await aClient.GetAsync(aAlvo.UrlBase, aCt);
        var xfo = response.Headers.TryGetValues("X-Frame-Options", out var xfoVals)
            ? string.Join(",", xfoVals) : null;
        var csp = response.Headers.TryGetValues("Content-Security-Policy", out var cspVals)
            ? string.Join(";", cspVals) : null;

        if (xfo != null || (csp?.Contains("frame-ancestors") == true))
            return new(Codigo, Nome, Categoria, StatusControle.Passou,
                "Proteção contra clickjacking configurada.", xfo ?? csp);

        return new(Codigo, Nome, Categoria, StatusControle.Falhou,
            "X-Frame-Options ausente e CSP sem frame-ancestors.",
            null, "Adicione X-Frame-Options: DENY ou CSP: frame-ancestors 'self'");
    }
}

/// HTTP-06: Referrer-Policy
public class ReferrerPolicyCheck : ICheckRule
{
    public string Codigo => "HTTP-06";
    public string Nome => "Referrer-Policy";
    public string Categoria => "Http";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        var response = await aClient.GetAsync(aAlvo.UrlBase + aAlvo.HealthPath, aCt);
        var header = response.Headers.TryGetValues("Referrer-Policy", out var vals)
            ? string.Join(",", vals) : null;

        return header != null
            ? new(Codigo, Nome, Categoria, StatusControle.Passou, $"Referrer-Policy: {header}", header)
            : new(Codigo, Nome, Categoria, StatusControle.Aviso,
                "Referrer-Policy ausente.",
                null, "Adicione: Referrer-Policy: strict-origin-when-cross-origin");
    }
}

/// HTTP-07: Content-Security-Policy
public class CspCheck : ICheckRule
{
    public string Codigo => "HTTP-07";
    public string Nome => "Content-Security-Policy";
    public string Categoria => "Http";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        var response = await aClient.GetAsync(aAlvo.UrlBase, aCt);
        var csp = response.Headers.TryGetValues("Content-Security-Policy", out var vals)
            ? string.Join(";", vals) : null;

        if (csp == null)
            return new(Codigo, Nome, Categoria, StatusControle.Falhou,
                "CSP ausente.", null, "Implemente uma Content-Security-Policy.");

        // Olha a diretiva de script de verdade (script-src, ou default-src se não houver):
        // antes "'unsafe-inline' em style-src" + "script-src 'self'" virava aviso de script.
        var diretivas = Diretivas(csp);
        var scriptSrc = diretivas.GetValueOrDefault("script-src") ?? diretivas.GetValueOrDefault("default-src") ?? "";
        if (PermiteInline(scriptSrc))
            return new(Codigo, Nome, Categoria, StatusControle.Aviso,
                "CSP presente mas permite 'unsafe-inline' em scripts.", csp,
                "Remova 'unsafe-inline' do script-src ou use nonces/hashes.");

        var styleSrc = diretivas.GetValueOrDefault("style-src") ?? diretivas.GetValueOrDefault("default-src") ?? "";
        return new(Codigo, Nome, Categoria, StatusControle.Passou,
            PermiteInline(styleSrc)
                ? "CSP configurada. style-src permite 'unsafe-inline' (risco baixo: CSS não executa script)."
                : "CSP configurada.",
            csp);
    }

    internal static Dictionary<string, string> Diretivas(string aCsp)
    {
        var mapa = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var parte in aCsp.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var nomeValor = parte.Split(' ', 2, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            mapa.TryAdd(nomeValor[0], nomeValor.Length > 1 ? nomeValor[1] : "");
        }
        return mapa;
    }

    /// <summary>
    /// 'unsafe-inline' só vale se não houver nonce/hash/strict-dynamic: com eles,
    /// navegadores modernos ignoram o 'unsafe-inline' (é só compatibilidade com os antigos).
    /// </summary>
    private static bool PermiteInline(string aValor) =>
        aValor.Contains("'unsafe-inline'", StringComparison.OrdinalIgnoreCase)
        && !aValor.Contains("'nonce-", StringComparison.OrdinalIgnoreCase)
        && !aValor.Contains("'sha256-", StringComparison.OrdinalIgnoreCase)
        && !aValor.Contains("'sha384-", StringComparison.OrdinalIgnoreCase)
        && !aValor.Contains("'sha512-", StringComparison.OrdinalIgnoreCase)
        && !aValor.Contains("'strict-dynamic'", StringComparison.OrdinalIgnoreCase);
}

/// HTTP-08: HSTS
public class HstsCheck : ICheckRule
{
    public string Codigo => "HTTP-08";
    public string Nome => "HSTS (Strict-Transport-Security)";
    public string Categoria => "Http";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        if (aAlvo.Ambiente == "Dev")
            return new(Codigo, Nome, Categoria, StatusControle.Pulado, "HSTS não obrigatório em Dev.");

        if (!aAlvo.UrlBase.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            return new(Codigo, Nome, Categoria, StatusControle.Falhou, "HTTPS não configurado — HSTS impossível.");

        var response = await aClient.GetAsync(aAlvo.UrlBase + aAlvo.HealthPath, aCt);
        var hsts = response.Headers.TryGetValues("Strict-Transport-Security", out var vals)
            ? string.Join(",", vals) : null;

        return hsts != null
            ? new(Codigo, Nome, Categoria, StatusControle.Passou, $"HSTS: {hsts}", hsts)
            : new(Codigo, Nome, Categoria, StatusControle.Falhou,
                "HSTS ausente em ambiente não-Dev.",
                null, "Adicione: Strict-Transport-Security: max-age=31536000; includeSubDomains");
    }
}

/// HTTP-09: Ocultar stack (X-Powered-By, Server)
public class XPoweredByCheck : ICheckRule
{
    public string Codigo => "HTTP-09";
    public string Nome => "Stack não exposto (X-Powered-By / Server)";
    public string Categoria => "Http";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        var response = await aClient.GetAsync(aAlvo.UrlBase + aAlvo.HealthPath, aCt);
        var powered = response.Headers.TryGetValues("X-Powered-By", out var p) ? string.Join(",", p) : null;
        var server = response.Headers.TryGetValues("Server", out var s) ? string.Join(",", s) : null;

        var problemas = new List<string>();
        if (powered != null) problemas.Add($"X-Powered-By: {powered}");
        if (server?.Contains("Microsoft-IIS") == true || server?.Contains("Kestrel") == true)
            problemas.Add($"Server: {server}");

        if (!problemas.Any())
            return new(Codigo, Nome, Categoria, StatusControle.Passou, "Stack não exposto nos headers.");

        // Em Dev a própria regra considera aceitável: fica registrado, mas não desconta do score.
        return aAlvo.Ambiente == "Dev"
            ? new(Codigo, Nome, Categoria, StatusControle.Pulado,
                "Stack exposto (aceitável em Dev).", string.Join(" | ", problemas),
                "Em produção, remova X-Powered-By e suprima o header Server.")
            : new(Codigo, Nome, Categoria, StatusControle.Falhou,
                "Stack exposto em ambiente não-Dev.", string.Join(" | ", problemas),
                "Remova X-Powered-By no web.config: <remove name='X-Powered-By' />");
    }
}

/// HTTP-10: CORS seguro
public class CorsCheck : ICheckRule
{
    public string Codigo => "HTTP-10";
    public string Nome => "CORS seguro";
    public string Categoria => "Http";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        var request = new HttpRequestMessage(HttpMethod.Options, aAlvo.UrlBase + "/api/");
        request.Headers.Add("Origin", "https://evil.example.com");
        request.Headers.Add("Access-Control-Request-Method", "GET");

        try
        {
            var response = await aClient.SendAsync(request, aCt);
            var acao = response.Headers.TryGetValues("Access-Control-Allow-Origin", out var orig)
                ? string.Join(",", orig) : null;
            var creds = response.Headers.TryGetValues("Access-Control-Allow-Credentials", out var c)
                ? string.Join(",", c) : null;

            if (acao == "*" && creds?.Equals("true", StringComparison.OrdinalIgnoreCase) == true)
                return new(Codigo, Nome, Categoria, StatusControle.Falhou,
                    "CORS crítico: Allow-Origin: * + Allow-Credentials: true.",
                    $"Origin: {acao} | Credentials: {creds}",
                    "Nunca combine '*' com credentials=true. Restrinja as origens permitidas.");

            if (acao == "*")
                return new(Codigo, Nome, Categoria, StatusControle.Aviso,
                    "Allow-Origin: * permite qualquer origem.",
                    acao, "Restrinja a origens específicas do time RAD.");

            return new(Codigo, Nome, Categoria, StatusControle.Passou,
                "CORS restrito ou ausente (esperado para API privada).", acao ?? "(CORS não configurado)");
        }
        catch
        {
            return new(Codigo, Nome, Categoria, StatusControle.Aviso, "Não foi possível testar CORS (endpoint não respondeu OPTIONS).");
        }
    }
}

// ============================================================
// CATEGORIA API — 7 CONTROLES
// ============================================================

/// API-01: Health anônimo
public class HealthEndpointCheck : ICheckRule
{
    public string Codigo => "API-01";
    public string Nome => "Health endpoint anônimo";
    public string Categoria => "Api";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        try
        {
            var response = await aClient.GetAsync(aAlvo.UrlBase + aAlvo.HealthPath, aCt);
            return (int)response.StatusCode == 200
                ? new(Codigo, Nome, Categoria, StatusControle.Passou,
                    $"Health respondeu 200 sem autenticação.")
                : new(Codigo, Nome, Categoria, StatusControle.Falhou,
                    $"Health retornou {(int)response.StatusCode} — esperado 200.",
                    $"Status: {(int)response.StatusCode}",
                    "Configure o endpoint /health como anônimo no middleware de auth.");
        }
        catch (Exception ex)
        {
            return new(Codigo, Nome, Categoria, StatusControle.Falhou,
                "Health inacessível.", ex.Message,
                "Verifique se o IIS está rodando e o pool ativo.");
        }
    }
}

/// API-02: Rotas de negócio exigem JWT
public class AuthRequired401Check : ICheckRule
{
    public string Codigo => "API-02";
    public string Nome => "Rotas de negócio exigem JWT";
    public string Categoria => "Api";

    private const int MaxConfirmadas = 5;
    private const int MaxRequisicoes = 10;

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        // Só GET (leitura) e com placeholder preenchido: GET numa rota só-POST ou "/api/cargas/{id}"
        // literal caem no fallback do front e viravam falso "200 sem login".
        var rotas = SondaRota.GetsAutenticados(aAlvo);
        if (rotas.Count == 0)
            return new(Codigo, Nome, Categoria, StatusControle.Pulado,
                "Nenhuma rota GET autenticada cadastrada para este alvo.");

        var assinatura = await SondaRota.CapturarFallbackAsync(aClient, aAlvo, aCt);
        var protegidas = new List<string>();
        var falhas = new List<string>();
        var ignoradas = new List<string>();

        foreach (var rota in rotas.Take(MaxRequisicoes))
        {
            if (protegidas.Count + falhas.Count >= MaxConfirmadas) break;
            var caminho = SondaRota.Preencher(rota.Caminho);
            var r = await SondaRota.GetAsync(aClient, SondaRota.Url(aAlvo, caminho), null, aCt);

            if (r.Status is 401 or 403)
                protegidas.Add($"{caminho} → {r.Status}");
            else if (r.Redirecionou)
                protegidas.Add($"{caminho} → redirect para login");
            else if (SondaRota.EhFallback(r, caminho, assinatura))
                ignoradas.Add($"{caminho} → página do front (a rota não existe nesse caminho/método)");
            else if (r.Status is >= 200 and < 300)
                falhas.Add($"{caminho} → {r.Status} (esperado 401)");
            else
                ignoradas.Add($"{caminho} → {r.Status} (inconclusivo)");
        }

        var evidencia = string.Join("\n", falhas.Concat(protegidas).Concat(ignoradas));

        if (falhas.Count > 0)
            return new(Codigo, Nome, Categoria, StatusControle.Falhou,
                $"{falhas.Count} rota(s) responderam sem token.",
                evidencia,
                "Verifique [Authorize] nos controllers e a configuração do middleware JWT.");

        if (protegidas.Count == 0)
            return new(Codigo, Nome, Categoria, StatusControle.Aviso,
                "Nenhuma rota respondeu como API: todas caíram na página do front ou foram inconclusivas.",
                evidencia,
                "Confira se o caminho e o método das rotas cadastradas existem na API.");

        return new(Codigo, Nome, Categoria, StatusControle.Passou,
            $"{protegidas.Count} rota(s) GET autenticadas recusaram acesso sem token.",
            evidencia);
    }
}

/// API-03: Token inválido → 401
public class TokenInvalido401Check : ICheckRule
{
    public string Codigo => "API-03";
    public string Nome => "Token inválido retorna 401";
    public string Categoria => "Api";

    /// <summary>JWT forjado sem assinatura (alg=none): uma API correta tem que recusar.</summary>
    internal const string TokenForjado = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhdHRhY2tlciJ9.";
    private const int MaxTentativas = 5;

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        var rotas = SondaRota.GetsAutenticados(aAlvo);
        if (rotas.Count == 0)
            return new(Codigo, Nome, Categoria, StatusControle.Pulado, "Nenhuma rota GET autenticada cadastrada.");

        // Só vale testar o token forjado numa rota que comprovadamente exige login (401 sem token).
        // Antes pegava a 1ª rota cadastrada; se ela caía no fallback do front, dava "200 com token inválido".
        foreach (var rota in rotas.Take(MaxTentativas))
        {
            var caminho = SondaRota.Preencher(rota.Caminho);
            var url = SondaRota.Url(aAlvo, caminho);
            var semToken = await SondaRota.GetAsync(aClient, url, null, aCt);
            if (semToken.Status is not (401 or 403)) continue;

            var r = await SondaRota.GetAsync(aClient, url, TokenForjado, aCt);

            if (r.Status is 401 or 403 || r.Redirecionou)
                return new(Codigo, Nome, Categoria, StatusControle.Passou,
                    $"Token forjado (alg=none) recusado em {caminho}.",
                    $"{caminho}: sem token → {semToken.Status}; token forjado → {(r.Redirecionou ? "redirect" : r.Status)}");

            if (r.Status == 500)
            {
                var temStack = r.Corpo.Contains("StackTrace") || r.Corpo.Contains("Exception") || r.Corpo.Contains("at ");
                return new(Codigo, Nome, Categoria, StatusControle.Falhou,
                    temStack ? "Token inválido causou 500 com stack trace!" : "Token inválido causou 500.",
                    r.Corpo.Length > 500 ? r.Corpo[..500] : r.Corpo,
                    "Configure o middleware JWT para retornar 401, não 500. Não exponha stack traces.");
            }

            if (r.Status is >= 200 and < 300 && !SondaRota.EhFallback(r, caminho, null))
                return new(Codigo, Nome, Categoria, StatusControle.Falhou,
                    $"{caminho} exige login, mas aceitou um token forjado sem assinatura (alg=none).",
                    $"{caminho}: sem token → {semToken.Status}; token forjado → {r.Status}",
                    "Valide a assinatura do JWT (ValidateIssuerSigningKey = true) e nunca aceite alg=none.");

            return new(Codigo, Nome, Categoria, StatusControle.Aviso,
                $"Token inválido retornou {r.Status} em {caminho} (esperado 401).",
                null, "Verifique a configuração do JwtBearer.Events.OnChallenge.");
        }

        return new(Codigo, Nome, Categoria, StatusControle.Pulado,
            "Nenhuma rota protegida (401 sem token) encontrada para testar o token inválido. Veja o API-02.");
    }
}

/// API-04: Método não permitido → 405
public class MetodoNaoPermitido405Check : ICheckRule
{
    public string Codigo => "API-04";
    public string Nome => "Método não permitido → 405";
    public string Categoria => "Api";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        var request = new HttpRequestMessage(HttpMethod.Delete, aAlvo.UrlBase + aAlvo.HealthPath);
        var response = await aClient.SendAsync(request, aCt);
        var status = (int)response.StatusCode;

        if (status is 405 or 404)
            return new(Codigo, Nome, Categoria, StatusControle.Passou,
                $"DELETE /health retornou {status} (esperado).");

        if (status == 500)
        {
            var body = await response.Content.ReadAsStringAsync(aCt);
            return new(Codigo, Nome, Categoria, StatusControle.Falhou,
                "Método não permitido causou 500.",
                body.Length > 300 ? body[..300] : body,
                "Configure middleware de tratamento de exceção e use [HttpGet] explicitamente nos endpoints.");
        }

        return new(Codigo, Nome, Categoria, StatusControle.Aviso,
            $"DELETE /health retornou {status} (esperado 405).");
    }
}

/// API-05: Body inválido → 400 sem vazar interno
public class BodyInvalido400Check : ICheckRule
{
    public string Codigo => "API-05";
    public string Nome => "Body inválido retorna 400 sem stack trace";
    public string Categoria => "Api";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        var rotaPost = aAlvo.Rotas.FirstOrDefault(r => r.Metodo == "POST" && r.TipoRota == "Publica");
        if (rotaPost == null)
            return new(Codigo, Nome, Categoria, StatusControle.Pulado, "Nenhum endpoint POST público cadastrado.");

        var content = new StringContent("{ JSON INVÁLIDO >>>", System.Text.Encoding.UTF8, "application/json");
        var response = await aClient.PostAsync(aAlvo.UrlBase + rotaPost.Caminho, content, aCt);
        var body = await response.Content.ReadAsStringAsync(aCt);
        var status = (int)response.StatusCode;

        var temStack = body.Contains("StackTrace") || body.Contains("at System.") || body.Contains("SqlException");

        if (status == 400 && !temStack)
            return new(Codigo, Nome, Categoria, StatusControle.Passou, "Body inválido retornou 400 sem vazar internos.");

        if (temStack)
            return new(Codigo, Nome, Categoria, StatusControle.Falhou,
                "Resposta de erro vaza stack trace ou detalhes internos!",
                body.Length > 500 ? body[..500] : body,
                "Configure app.UseExceptionHandler e nunca retorne exception details em produção.");

        return new(Codigo, Nome, Categoria, StatusControle.Aviso,
            $"Body inválido retornou {status} (esperado 400).");
    }
}

/// API-06: Rate limit
/// Prioriza a rota de login (onde a falta de limite permite força bruta). Respeita o RpsMaximo do alvo.
public class RateLimitCheck : ICheckRule
{
    public string Codigo => "API-06";
    public string Nome => "Rate limit ativo";
    public string Categoria => "Api";

    private static readonly string[] HeadersLimite =
        ["RateLimit-Limit", "RateLimit-Policy", "X-RateLimit-Limit", "X-Rate-Limit-Limit", "Retry-After"];

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        var urlBase = aAlvo.BaseRotas;
        var login = aAlvo.Rotas.FirstOrDefault(r => r.Metodo == "POST" &&
            (r.Caminho.Contains("login", StringComparison.OrdinalIgnoreCase) ||
             r.Caminho.Contains("auth", StringComparison.OrdinalIgnoreCase) ||
             r.Caminho.Contains("token", StringComparison.OrdinalIgnoreCase)));

        var total = Math.Clamp(aAlvo.RpsMaximo, 5, 30);
        var corpoLogin = System.Text.Json.JsonSerializer.Serialize(new
        {
            email = "ratelimit-probe@radtestsecurity.invalid",
            usuario = "ratelimit-probe@radtestsecurity.invalid",
            senha = "nao-e-a-senha",
            password = "nao-e-a-senha"
        });

        HttpRequestMessage Montar() => login != null
            ? new HttpRequestMessage(HttpMethod.Post, urlBase + login.Caminho)
            {
                Content = new StringContent(corpoLogin, System.Text.Encoding.UTF8, "application/json")
            }
            : new HttpRequestMessage(HttpMethod.Get, urlBase + aAlvo.HealthPath);

        var alvoTeste = login != null ? $"POST {login.Caminho}" : $"GET {aAlvo.HealthPath}";
        var statusVistos = new List<int>();
        string? headerVisto = null;

        // Rajada: 'total' requisições concorrentes (uma janela de ~1s no RpsMaximo autorizado)
        var tarefas = Enumerable.Range(0, total).Select(async _ =>
        {
            try
            {
                using var req = Montar();
                using var resp = await aClient.SendAsync(req, aCt);
                lock (statusVistos)
                {
                    statusVistos.Add((int)resp.StatusCode);
                    // Todos em HeadersLimite são headers de RESPOSTA; resp.Content.Headers.Contains lançaria
                    // "Misused header name" para Retry-After/RateLimit-*. Olhamos só resp.Headers.
                    headerVisto ??= HeadersLimite.FirstOrDefault(h => resp.Headers.Contains(h));
                }
            }
            catch (HttpRequestException) { /* conexão recusada conta como sem resposta */ }
        });
        await Task.WhenAll(tarefas);

        var evidencia = $"{alvoTeste} × {total}: " + string.Join(", ",
            statusVistos.GroupBy(s => s).OrderBy(g => g.Key).Select(g => $"{g.Key}×{g.Count()}"));

        if (statusVistos.Contains(429))
            return new(Codigo, Nome, Categoria, StatusControle.Passou,
                $"Rate limit ativo — HTTP 429 numa rajada de {total} requisições em {alvoTeste}.", evidencia);

        if (headerVisto != null)
            return new(Codigo, Nome, Categoria, StatusControle.Passou,
                $"Limite declarado pelo header {headerVisto} (não estourou com {total} requisições).", evidencia);

        if (login != null)
            return new(Codigo, Nome, Categoria, StatusControle.Falhou,
                $"Login aceitou {total} tentativas seguidas sem 429 nem header de limite — força bruta possível.",
                evidencia,
                "Aplique AddRateLimiter com política por IP/usuário na rota de login (ex.: 5 tentativas/minuto) e bloqueio progressivo.");

        return new(Codigo, Nome, Categoria, StatusControle.Aviso,
            $"Rate limit não detectado em {total} requisições (rota de login não cadastrada — testado só o health).",
            evidencia,
            "Cadastre a rota de login do alvo para testar força bruta e implemente AddRateLimiter.");
    }
}

/// API-07: Path traversal rejeitado
/// A URL é enviada sem normalização (o .NET colapsaria "../" e o teste não chegaria ao servidor).
public class PathTraversalCheck : ICheckRule
{
    public string Codigo => "API-07";
    public string Nome => "Path traversal rejeitado";
    public string Categoria => "Api";

    // Sufixos de caminho (após a URL base)
    private static readonly string[] _caminhos = [
        "../appsettings.json",
        "..%2Fappsettings.json",
        "..%5Cappsettings.json",
        "%2e%2e%2fappsettings.json",
        "..%252Fappsettings.json",
        "....//appsettings.json",
        "..\\web.config",
        "static/..%2F..%2Fweb.config",
        "../../../../../../etc/passwd",
        "..%2F..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd",
        "..%5C..%5C..%5C..%5C..%5C..%5Cwindows%5Cwin.ini",
    ];

    // Valores para parâmetros de arquivo em rotas autorizadas
    private static readonly string[] _valoresParametro = [
        "../appsettings.json",
        "..\\..\\web.config",
        "../../../../../../etc/passwd",
        "..\\..\\..\\..\\..\\..\\windows\\win.ini",
    ];

    private static readonly string[] _nomesParametro = ["file", "path", "arquivo", "caminho", "nome"];

    /// Conteúdo que só aparece se o arquivo do servidor foi lido.
    private static readonly System.Text.RegularExpressions.Regex Assinatura = new(
        "\"ConnectionStrings\"\\s*:|\"JwtSettings\"\\s*:|<system\\.webServer>|<system\\.web>|root:x:0:0:|\\[fonts\\]|for 16-bit app support",
        System.Text.RegularExpressions.RegexOptions.IgnoreCase);

    internal static bool ConteudoSensivel(string aCorpo) => Assinatura.IsMatch(aCorpo);

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        var urlBase = aAlvo.BaseRotas;
        var urls = _caminhos.Select(c => $"{urlBase}/{c}").ToList();

        foreach (var rota in aAlvo.Rotas.Where(r => r.PermiteAtaque && r.Metodo == "GET" && !r.Caminho.Contains('{')))
            foreach (var nome in _nomesParametro)
                foreach (var valor in _valoresParametro)
                {
                    var sep = rota.Caminho.Contains('?') ? "&" : "?";
                    urls.Add($"{urlBase}{rota.Caminho}{sep}{nome}={Uri.EscapeDataString(valor)}");
                }

        var falhas = new List<string>();
        foreach (var url in urls)
        {
            try
            {
                var uri = new Uri(url, new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true });
                using var response = await aClient.GetAsync(uri, aCt);
                if (!response.IsSuccessStatusCode) continue;
                var body = await response.Content.ReadAsStringAsync(aCt);
                if (ConteudoSensivel(body))
                    falhas.Add($"{url[urlBase.Length..]} → {(int)response.StatusCode} com conteúdo de arquivo do servidor");
            }
            catch (Exception ex) when (ex is HttpRequestException or UriFormatException) { /* recusado = ok */ }
        }

        return falhas.Count == 0
            ? new(Codigo, Nome, Categoria, StatusControle.Passou,
                $"Path traversal rejeitado em {urls.Count} tentativas (caminho e parâmetros de arquivo).")
            : new(Codigo, Nome, Categoria, StatusControle.Falhou,
                "Path traversal retornou conteúdo de arquivo do servidor!",
                string.Join("\n", falhas),
                "Nunca monte caminho de arquivo com entrada do usuário; use Path.GetFullPath e confira se continua dentro da pasta permitida. No IIS, mantenha requestFiltering ativo.");
    }
}

/// API-08: Open redirect
/// Injeta um destino externo benigno em parâmetros de redirect comuns e vê se o servidor redireciona
/// para fora. Só GET; não segue o redirect (olha o Location). Nada é alterado no alvo.
public class OpenRedirectCheck : ICheckRule
{
    public string Codigo => "API-08";
    public string Nome => "Open redirect";
    public string Categoria => "Api";

    private static readonly string[] _parametros = ["next", "url", "returnUrl", "redirect", "return", "returnTo", "dest"];
    private const int MaxRequisicoes = 14;

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true
        };
        ProxySaida.AplicarEm(handler);
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(12) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("RadTestSecurity-Checagem/1.0");
        http.DefaultRequestHeaders.Add("X-RadTestSecurity", "checagem-controlada");

        var baseUrl = aAlvo.UrlBase.TrimEnd('/');
        var caminhos = new List<string> { "/" };
        caminhos.AddRange(aAlvo.Rotas
            .Where(r => r.Metodo.Equals("GET", StringComparison.OrdinalIgnoreCase) && !r.Caminho.Contains('{'))
            .Where(r => r.PermiteAtaque
                        || r.Caminho.Contains("login", StringComparison.OrdinalIgnoreCase)
                        || r.Caminho.Contains("logout", StringComparison.OrdinalIgnoreCase)
                        || r.Caminho.Contains("auth", StringComparison.OrdinalIgnoreCase))
            .Select(r => "/" + r.Caminho.TrimStart('/'))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(3));

        var falhas = new List<string>();
        var enviadas = 0;
        var testou = false;

        foreach (var caminho in caminhos)
        {
            foreach (var parametro in _parametros)
            {
                if (enviadas >= MaxRequisicoes) break;
                enviadas++;
                var sep = caminho.Contains('?') ? "&" : "?";
                var url = $"{baseUrl}{caminho}{sep}{parametro}={Uri.EscapeDataString(AnaliseInjecao.DestinoCanarioRedirect)}";
                try
                {
                    using var resp = await http.GetAsync(url, aCt);
                    testou = true;
                    if ((int)resp.StatusCode is < 300 or >= 400) continue;
                    var location = resp.Headers.Location?.ToString();
                    if (AnaliseInjecao.RedirecionaParaHostExterno(location))
                        falhas.Add($"{caminho}?{parametro}= → {(int)resp.StatusCode} Location: {location}");
                }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !aCt.IsCancellationRequested) { }
            }
            if (enviadas >= MaxRequisicoes) break;
        }

        if (falhas.Count > 0)
            return new(Codigo, Nome, Categoria, StatusControle.Falhou,
                "Parâmetro de redirect aceita destino externo (open redirect).",
                string.Join("\n", falhas),
                "Valide o destino: aceite só caminhos relativos ou uma allowlist de hosts. Nunca redirecione para uma URL arbitrária do usuário.");

        return testou
            ? new(Codigo, Nome, Categoria, StatusControle.Passou,
                $"Nenhum parâmetro de redirect levou a host externo ({enviadas} tentativa(s)).")
            : new(Codigo, Nome, Categoria, StatusControle.Pulado,
                "Não foi possível testar open redirect (o alvo não respondeu às sondas).");
    }
}

/// API-09: Path traversal / LFI por parâmetro
/// Tenta LER marcadores clássicos de arquivo de sistema (etc/passwd, win.ini) por parâmetros de caminho.
/// Só detecta a assinatura na resposta — nunca escreve. Complementa o API-07 (foco em parâmetro de arquivo).
public class LfiCheck : ICheckRule
{
    public string Codigo => "API-09";
    public string Nome => "Path traversal / LFI por parâmetro";
    public string Categoria => "Api";

    private const int MaxRequisicoes = 15;

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        var urlBase = aAlvo.BaseRotas;
        var rotas = aAlvo.Rotas
            .Where(r => r.Metodo.Equals("GET", StringComparison.OrdinalIgnoreCase) && r.PermiteAtaque && !r.Caminho.Contains('{'))
            .Select(r => r.Caminho)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        // Sem rota liberada para ataque, testa só a raiz (um ?file= benigno não muda estado).
        if (rotas.Count == 0) rotas.Add("/");

        var falhas = new List<string>();
        var enviadas = 0;
        var testou = false;

        foreach (var caminho in rotas)
        {
            foreach (var parametro in AnaliseInjecao.ParametrosArquivo)
            {
                foreach (var payload in AnaliseInjecao.PayloadsLfi)
                {
                    if (enviadas >= MaxRequisicoes) break;
                    enviadas++;
                    var baseCaminho = caminho.StartsWith('/') ? caminho : "/" + caminho;
                    var sep = baseCaminho.Contains('?') ? "&" : "?";
                    var url = $"{urlBase}{baseCaminho}{sep}{parametro}={Uri.EscapeDataString(payload)}";
                    try
                    {
                        using var resp = await aClient.GetAsync(url, aCt);
                        testou = true;
                        if (!resp.IsSuccessStatusCode) continue;
                        var corpo = await resp.Content.ReadAsStringAsync(aCt);
                        if (AnaliseInjecao.AssinaturaLfi(corpo) is { } assinatura)
                            falhas.Add($"{baseCaminho}?{parametro}={payload} → leu arquivo do servidor (assinatura: {assinatura})");
                    }
                    catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !aCt.IsCancellationRequested) { }
                }
                if (enviadas >= MaxRequisicoes) break;
            }
            if (enviadas >= MaxRequisicoes) break;
        }

        if (falhas.Count > 0)
            return new(Codigo, Nome, Categoria, StatusControle.Falhou,
                "Parâmetro de arquivo leu conteúdo do sistema de arquivos (path traversal / LFI)!",
                string.Join("\n", falhas),
                "Nunca monte caminho de arquivo com entrada do usuário. Use um id/allowlist e Path.GetFullPath para confirmar que o resultado continua dentro da pasta permitida.");

        return testou
            ? new(Codigo, Nome, Categoria, StatusControle.Passou,
                $"Nenhum parâmetro leu arquivo do servidor ({enviadas} tentativa(s) de traversal).")
            : new(Codigo, Nome, Categoria, StatusControle.Pulado,
                "Não foi possível testar LFI (o alvo não respondeu às sondas).");
    }
}

/// API-10: Erro verboso / stack trace exposto
/// Provoca um erro benigno (valor de tipo errado num parâmetro) e detecta stack trace / página de exceção.
/// Só GET com valores inofensivos. Em Dev a página de exceção é esperada (vira aviso).
public class ErroVerbosoCheck : ICheckRule
{
    public string Codigo => "API-10";
    public string Nome => "Erro verboso / stack trace exposto";
    public string Categoria => "Api";

    // Valores que costumam quebrar o binding/parse sem alterar nada (overflow, data impossível, tipo errado).
    private static readonly string[] _valoresRuins = ["99999999999999999999999999", "rts_nao_numero", "2026-99-99T99:99:99"];
    private static readonly string[] _parametros = ["id", "page", "pagina", "data", "inicio", "count", "size"];
    private const int MaxRequisicoes = 12;

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        var urlBase = aAlvo.BaseRotas;
        var caminhos = new List<string> { aAlvo.HealthPath };
        caminhos.AddRange(aAlvo.Rotas
            .Where(r => r.Metodo.Equals("GET", StringComparison.OrdinalIgnoreCase) && !r.Caminho.Contains('{'))
            .Where(r => r.PermiteAtaque || r.TipoRota == "Publica")
            .Select(r => r.Caminho)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(3));

        var achados = new List<string>();
        var enviadas = 0;
        var testou = false;

        foreach (var caminho in caminhos)
        {
            var baseCaminho = string.IsNullOrWhiteSpace(caminho) ? "/" : (caminho.StartsWith('/') ? caminho : "/" + caminho);
            foreach (var parametro in _parametros)
            {
                foreach (var valor in _valoresRuins)
                {
                    if (enviadas >= MaxRequisicoes) break;
                    enviadas++;
                    var sep = baseCaminho.Contains('?') ? "&" : "?";
                    var url = $"{urlBase}{baseCaminho}{sep}{parametro}={Uri.EscapeDataString(valor)}";
                    try
                    {
                        using var resp = await aClient.GetAsync(url, aCt);
                        testou = true;
                        var corpo = await resp.Content.ReadAsStringAsync(aCt);
                        if (AnaliseInjecao.AssinaturaStackTrace(corpo) is { } assinatura)
                        {
                            var trecho = corpo.Length > 300 ? corpo[..300] : corpo;
                            achados.Add($"{baseCaminho}?{parametro}={valor} → HTTP {(int)resp.StatusCode}, vazou \"{assinatura}\"\n{trecho}");
                        }
                    }
                    catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !aCt.IsCancellationRequested) { }
                }
                if (enviadas >= MaxRequisicoes) break;
            }
            if (enviadas >= MaxRequisicoes) break;
        }

        if (achados.Count == 0)
            return testou
                ? new(Codigo, Nome, Categoria, StatusControle.Passou,
                    $"Erros não vazaram stack trace nem detalhes internos ({enviadas} sonda(s)).")
                : new(Codigo, Nome, Categoria, StatusControle.Pulado,
                    "Não foi possível testar erro verboso (o alvo não respondeu às sondas).");

        var evidencia = string.Join("\n---\n", achados.Take(3));
        var recomendacao = "Trate exceções no middleware (app.UseExceptionHandler) e devolva ProblemDetails genérico. " +
            "Nunca exponha stack trace, tipo de exceção ou caminho do servidor. Desligue a página de exceção fora de Dev.";

        // Em Dev a página de exceção detalhada é esperada: fica como aviso, não reprova.
        return aAlvo.Ambiente == "Dev"
            ? new(Codigo, Nome, Categoria, StatusControle.Aviso,
                "Erro expõe stack trace/detalhes internos (aceitável em Dev; não pode ir assim para Homolog/Produção).",
                evidencia, recomendacao)
            : new(Codigo, Nome, Categoria, StatusControle.Falhou,
                "Erro expõe stack trace ou detalhes internos do servidor.", evidencia, recomendacao);
    }
}

// ============================================================
// CATEGORIA FRONT — 5 CONTROLES
// ============================================================

/// FRT-01: Redirect para login
public class PaginaAutenticadaRedirectCheck : ICheckRule
{
    public string Codigo => "FRT-01";
    public string Nome => "Páginas autenticadas redirecionam para login";
    public string Categoria => "Front";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        // Só páginas do front. Rota de API sem token tem que dar 401 (API-02), não redirect:
        // antes "/api/cargas → 401" era contado como falha.
        var paginas = SondaRota.GetsAutenticados(aAlvo, c => !SondaRota.EhRotaDeApi(c)).Take(3).ToList();
        if (paginas.Count == 0)
            return new(Codigo, Nome, Categoria, StatusControle.Pulado,
                "Nenhuma página de front autenticada cadastrada. Rota de API sem token deve responder 401 (coberto pelo API-02).");

        var assinatura = await SondaRota.CapturarFallbackAsync(aClient, aAlvo, aCt);
        var protegidas = new List<string>();
        var shellSpa = new List<string>();
        var falhas = new List<string>();
        var ignoradas = new List<string>();

        foreach (var rota in paginas)
        {
            var caminho = SondaRota.Preencher(rota.Caminho);
            var r = await SondaRota.GetAsync(aClient, SondaRota.Url(aAlvo, caminho), null, aCt);

            if (r.Redirecionou)
                protegidas.Add($"{caminho} → redirect para login");
            else if (r.Status is 401 or 403)
                protegidas.Add($"{caminho} → {r.Status}");
            else if (assinatura != null && SondaRota.EhFallback(r, caminho, assinatura))
                shellSpa.Add($"{caminho} → shell do SPA (mesma página para qualquer caminho, sem dado)");
            else if (r.Status is >= 200 and < 300)
                falhas.Add($"{caminho} → {r.Status} sem redirect");
            else
                ignoradas.Add($"{caminho} → {r.Status} (inconclusivo)");
        }

        var evidencia = string.Join("\n", falhas.Concat(protegidas).Concat(shellSpa).Concat(ignoradas));

        if (falhas.Count > 0)
            return new(Codigo, Nome, Categoria, StatusControle.Falhou,
                "Páginas autenticadas abrem sem token.",
                evidencia,
                "Configure guarda de rota no React/Next.js e middleware de auth no servidor.");

        if (protegidas.Count == 0 && shellSpa.Count > 0)
            return new(Codigo, Nome, Categoria, StatusControle.Passou,
                "SPA: o servidor entrega o shell público (sem dado); a guarda de rota roda no navegador e os dados ficam protegidos pela API (API-02).",
                evidencia);

        if (protegidas.Count == 0)
            return new(Codigo, Nome, Categoria, StatusControle.Pulado,
                "Não deu para confirmar: as páginas cadastradas responderam de forma inconclusiva.",
                evidencia);

        return new(Codigo, Nome, Categoria, StatusControle.Passou,
            "Páginas autenticadas redirecionam ou negam acesso sem token.",
            evidencia);
    }
}

/// FRT-02: Storage de token (documentação)
public class StorageTokenCheck : ICheckRule
{
    public string Codigo => "FRT-02";
    public string Nome => "Token não persistido em localStorage";
    public string Categoria => "Front";

    public Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        // Verificação via documentação do conector — não via XSS
        // O conector GestaoDesconto declara sessionStorage (ok)
        // Para outros, não dá para verificar de fora: fica como lembrete de revisão manual,
        // fora do score (um aviso que a ferramenta não consegue checar não pode descontar nota).
        var resultado = aAlvo.ConectorNav?.Codigo == "GestaoDesconto"
            ? new ResultadoCheck(Codigo, Nome, Categoria, StatusControle.Passou,
                "GestaoDesconto usa sessionStorage por padrão (documentado).")
            : new ResultadoCheck(Codigo, Nome, Categoria, StatusControle.Pulado,
                "Verificação manual: confirme que tokens não são gravados em localStorage (não dá para checar automaticamente).",
                null, "Use sessionStorage ou httpOnly cookies. Nunca localStorage para JWTs.");

        return Task.FromResult(resultado);
    }
}

/// FRT-03: Cache de assets estáticos
public class StaticCacheCheck : ICheckRule
{
    public string Codigo => "FRT-03";
    public string Nome => "Cache de assets estáticos";
    public string Categoria => "Front";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        // Tenta assets _next/static (Next.js) ou /static
        var paths = new[] { "/_next/static/", "/static/", "/assets/" };
        foreach (var path in paths)
        {
            try
            {
                var response = await aClient.GetAsync(aAlvo.UrlBase + path, aCt);
                if (response.IsSuccessStatusCode || (int)response.StatusCode == 403)
                {
                    var cc = response.Headers.TryGetValues("Cache-Control", out var vals)
                        ? string.Join(",", vals) : null;
                    if (cc?.Contains("max-age") == true || cc?.Contains("public") == true)
                        return new(Codigo, Nome, Categoria, StatusControle.Passou,
                            $"Assets estáticos com cache adequado: {cc}", path);
                    return new(Codigo, Nome, Categoria, StatusControle.Aviso,
                        "Assets estáticos sem Cache-Control adequado.", cc ?? "(ausente)",
                        "Configure Cache-Control: public, max-age=31536000, immutable para _next/static.");
                }
            }
            catch { /* tenta próximo */ }
        }
        return new(Codigo, Nome, Categoria, StatusControle.Pulado, "Não foi possível verificar assets estáticos.");
    }
}

/// FRT-04: Login sem enumeração de usuário
public class LoginSemEnumeracaoCheck : ICheckRule
{
    public string Codigo => "FRT-04";
    public string Nome => "Login sem enumeração de usuário";
    public string Categoria => "Front";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        var loginRota = aAlvo.Rotas.FirstOrDefault(r =>
            r.Caminho.Contains("login", StringComparison.OrdinalIgnoreCase) ||
            r.Caminho.Contains("auth", StringComparison.OrdinalIgnoreCase) ||
            r.Caminho.Contains("token", StringComparison.OrdinalIgnoreCase));

        if (loginRota == null)
            return new(Codigo, Nome, Categoria, StatusControle.Pulado, "Rota de login não cadastrada.");

        // Testa dois cenários: usuário existe/não existe com senha errada
        var payloadBad1 = System.Text.Json.JsonSerializer.Serialize(new { usuario = "usuario.nao.existe.xyz@rad", senha = "senhaerrada" });
        var payloadBad2 = System.Text.Json.JsonSerializer.Serialize(new { usuario = "admin@radinfo.com.br", senha = "senhaerrada" });

        var r1 = await aClient.PostAsync(aAlvo.UrlBase + loginRota.Caminho,
            new StringContent(payloadBad1, System.Text.Encoding.UTF8, "application/json"), aCt);
        var r2 = await aClient.PostAsync(aAlvo.UrlBase + loginRota.Caminho,
            new StringContent(payloadBad2, System.Text.Encoding.UTF8, "application/json"), aCt);

        var body1 = await r1.Content.ReadAsStringAsync(aCt);
        var body2 = await r2.Content.ReadAsStringAsync(aCt);

        // Enumeração: mensagens diferentes ou status diferentes
        var statusDiff = r1.StatusCode != r2.StatusCode;
        var msgDiff = body1 != body2 &&
            (body1.Length > 0 && body2.Length > 0) &&
            Math.Abs(body1.Length - body2.Length) > 20;

        if (statusDiff || msgDiff)
            return new(Codigo, Nome, Categoria, StatusControle.Aviso,
                "Respostas de login diferentes podem vazar se usuário existe.",
                $"Status: {(int)r1.StatusCode} vs {(int)r2.StatusCode}",
                "Retorne sempre o mesmo status e mensagem genérica para credenciais inválidas.");

        return new(Codigo, Nome, Categoria, StatusControle.Passou,
            "Login retorna resposta uniforme para credenciais inválidas.");
    }
}

/// FRT-05: Front retorna HTML
public class HealthStatusCodeCheck : ICheckRule
{
    public string Codigo => "FRT-05";
    public string Nome => "Front retorna HTML (não JSON)";
    public string Categoria => "Front";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        if (aAlvo.Tipo == "ApiSeparada")
            return new(Codigo, Nome, Categoria, StatusControle.Pulado, "App é apenas API — sem front no mesmo origin.");

        var response = await aClient.GetAsync(aAlvo.UrlBase + "/", aCt);
        var contentType = response.Content.Headers.ContentType?.MediaType ?? "";
        var body = await response.Content.ReadAsStringAsync(aCt);

        if (contentType.Contains("text/html") || body.TrimStart().StartsWith("<!DOCTYPE", StringComparison.OrdinalIgnoreCase))
            return new(Codigo, Nome, Categoria, StatusControle.Passou, "Raiz retorna HTML (front estático ok).");

        return new(Codigo, Nome, Categoria, StatusControle.Falhou,
            "Raiz não retorna HTML — pode estar servindo JSON da API.",
            $"Content-Type: {contentType}",
            "Verifique se o IIS está servindo o wwwroot do front e não redirecionando para a API.");
    }
}

/// FRT-06: Front não servido em modo de desenvolvimento (Vite)
public class FrontModoDevCheck : ICheckRule
{
    public string Codigo => "FRT-06";
    public string Nome => "Front não servido em modo dev (Vite)";
    public string Categoria => "Front";

    // Artefatos que só o servidor de desenvolvimento (Vite) expõe; em produção o front é um build estático.
    private static readonly (string Caminho, Func<string, bool> Confere, string Rotulo)[] _sondas =
    [
        ("/package.json", EhPackageJson, "package.json (dependências e versões)"),
        ("/@vite/client", EhJsDev, "@vite/client (cliente de dev do Vite)"),
        ("/@react-refresh", EhJsDev, "@react-refresh (HMR do React)"),
        ("/src/main.tsx", EhJsFonte, "/src/main.tsx (código-fonte)"),
        ("/vite.config.ts", EhJsFonte, "vite.config.ts (configuração do build)"),
    ];

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        // A SPA responde 200 com o index.html para qualquer caminho: capture a referência para descartar o fallback.
        string? referencia = null;
        try
        {
            var r = await aClient.GetAsync(aAlvo.UrlBase + DetectorExposicao.CaminhoReferencia(), aCt);
            if (r.IsSuccessStatusCode) referencia = await r.Content.ReadAsStringAsync(aCt);
        }
        catch { }

        var expostos = new List<string>();
        foreach (var (caminho, confere, rotulo) in _sondas)
        {
            try
            {
                var resp = await aClient.GetAsync(aAlvo.UrlBase + caminho, aCt);
                if ((int)resp.StatusCode != 200) continue;
                var corpo = await resp.Content.ReadAsStringAsync(aCt);
                if (string.IsNullOrWhiteSpace(corpo)) continue;
                if (DetectorExposicao.MesmaQueReferencia(corpo, referencia)) continue; // é o fallback do SPA
                if (DetectorExposicao.PareceHtml(corpo)) continue;                      // é o index.html
                if (confere(corpo)) expostos.Add($"{caminho} → {rotulo}");
            }
            catch { }
        }

        if (expostos.Count == 0)
            return new(Codigo, Nome, Categoria, StatusControle.Passou,
                "Front não expõe artefatos de desenvolvimento (Vite): parece um build estático.");

        var detalhe = $"Front servido em modo DEV (Vite): código-fonte e dependências acessíveis sem login ({expostos.Count} artefato(s)).";
        var recomendacao = "Publique o build estático (vite build → dist/) servido pelo IIS; nunca sirva com 'npm run dev'. " +
            "Bloqueie /src, /@vite, /@react-refresh e /package.json no host.";

        // Em Dev é esperado (vira aviso); em Homolog/Cliente reprova.
        return aAlvo.Ambiente == "Dev"
            ? new(Codigo, Nome, Categoria, StatusControle.Aviso,
                detalhe + " Aceitável em Dev, mas não pode ir assim para Homolog/Produção.",
                string.Join("\n", expostos), recomendacao)
            : new(Codigo, Nome, Categoria, StatusControle.Falhou,
                detalhe, string.Join("\n", expostos), recomendacao);
    }

    private static bool EhPackageJson(string aCorpo)
    {
        var t = aCorpo.TrimStart('﻿', ' ', '\t', '\r', '\n');
        return t.StartsWith('{')
            && (t.Contains("\"dependencies\"", StringComparison.OrdinalIgnoreCase)
                || t.Contains("\"devDependencies\"", StringComparison.OrdinalIgnoreCase)
                || t.Contains("\"scripts\"", StringComparison.OrdinalIgnoreCase));
    }

    private static bool EhJsDev(string aCorpo) =>
        aCorpo.Contains("createHotContext", StringComparison.Ordinal)
        || aCorpo.Contains("import.meta", StringComparison.Ordinal)
        || aCorpo.Contains("vite", StringComparison.OrdinalIgnoreCase)
        || EhJsFonte(aCorpo);

    private static bool EhJsFonte(string aCorpo) =>
        !DetectorExposicao.PareceHtml(aCorpo)
        && System.Text.RegularExpressions.Regex.IsMatch(aCorpo, @"\b(import|export)\b");
}

// ============================================================
// CATEGORIA CONFIG — 3 CONTROLES
// ============================================================

/// CFG-01: Pool IIS isolado (checklist manual)
public class PoolIsoladoCheck : ICheckRule
{
    public string Codigo => "CFG-01";
    public string Nome => "Pool IIS isolado (checklist)";
    public string Categoria => "Config";

    public Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        // Checklist declarativo — validação real requer acesso ao servidor.
        // Lembrete de revisão manual: fica registrado, mas fora do score.
        return Task.FromResult(new ResultadoCheck(Codigo, Nome, Categoria, StatusControle.Pulado,
            "Verificação manual: confirme pool dedicado, 32-bit desativado e identity correta (requer acesso ao servidor).",
            null,
            "Checklist IIS:\n" +
            "• ApplicationPool dedicado (não DefaultAppPool)\n" +
            "• Enable 32-Bit Applications: False\n" +
            "• Identity: ApplicationPoolIdentity ou conta de serviço\n" +
            "• .NET CLR Version: No Managed Code (para Kestrel/ANCM)"));
    }
}

/// CFG-02: appsettings não expostos
public class AppSettingsExpostoCheck : ICheckRule
{
    public string Codigo => "CFG-02";
    public string Nome => "appsettings.json não exposto";
    public string Categoria => "Config";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        var paths = new[]
        {
            "/appsettings.json",
            "/appsettings.Production.json",
            "/appsettings.Database.json",
            "/web.config"
        };

        var expostos = new List<string>();
        foreach (var path in paths)
        {
            try
            {
                var response = await aClient.GetAsync(aAlvo.UrlBase + path, aCt);
                if ((int)response.StatusCode == 200)
                {
                    var body = await response.Content.ReadAsStringAsync(aCt);
                    if (body.Contains("ConnectionStrings") || body.Contains("JwtSettings") || body.Contains("<system.web"))
                        expostos.Add($"{path} → 200 com conteúdo sensível");
                }
            }
            catch { }
        }

        return expostos.Count == 0
            ? new(Codigo, Nome, Categoria, StatusControle.Passou, "Arquivos de configuração não acessíveis via HTTP.")
            : new(Codigo, Nome, Categoria, StatusControle.Falhou,
                "Arquivos de configuração EXPOSTOS!",
                string.Join("\n", expostos),
                "Adicione <requestFiltering> no web.config para bloquear *.json e *.config.");
    }
}

/// CFG-03: Swagger não exposto em produção
public class SwaggerExpostoCheck : ICheckRule
{
    public string Codigo => "CFG-03";
    public string Nome => "Swagger não exposto em produção";
    public string Categoria => "Config";

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        if (aAlvo.Ambiente == "Dev")
            return new(Codigo, Nome, Categoria, StatusControle.Pulado, "Swagger aceitável em Dev.");

        // SPA devolve o index.html com 200 para qualquer caminho: compara com um caminho que não existe
        string? referencia = null;
        try
        {
            var r = await aClient.GetAsync(aAlvo.UrlBase + DetectorExposicao.CaminhoReferencia(), aCt);
            if (r.IsSuccessStatusCode) referencia = await r.Content.ReadAsStringAsync(aCt);
        }
        catch { }

        var paths = new[] { "/swagger", "/swagger/index.html", "/swagger/v1/swagger.json" };
        foreach (var path in paths)
        {
            try
            {
                var response = await aClient.GetAsync(aAlvo.UrlBase + path, aCt);
                var corpo = await response.Content.ReadAsStringAsync(aCt);
                if (DetectorExposicao.EstaExposto((int)response.StatusCode, corpo, DetectorExposicao.TipoDoCaminho(path), referencia, out _))
                    return new(Codigo, Nome, Categoria, StatusControle.Aviso,
                        $"Swagger acessível em {aAlvo.Ambiente}: {path}",
                        $"Status {(int)response.StatusCode} em {path} com conteúdo do Swagger",
                        "Desabilite Swagger em produção: if (!app.Environment.IsDevelopment()) — não adicione UseSwagger.");
            }
            catch { }
        }

        return new(Codigo, Nome, Categoria, StatusControle.Passou,
            "Swagger não acessível em ambiente não-Dev.");
    }
}

/// CFG-04: proteção de rota não depende só do middleware (Next.js) — CVE-2025-29927
public class MiddlewareBypassCheck : ICheckRule
{
    public string Codigo => "CFG-04";
    public string Nome => "Middleware do Next.js não é contornável";
    public string Categoria => "Config";

    // Rotas típicas de área logada, além da raiz
    private static readonly string[] _candidatos = ["", "/admin", "/dashboard", "/painel", "/app", "/home", "/conta", "/account"];

    // Valores de x-middleware-subrequest que exploram a CVE-2025-29927 (App Router e Pages Router, versões diferentes)
    private static readonly string[] _bypass =
    [
        "middleware",
        "src/middleware",
        "middleware:middleware:middleware:middleware:middleware",
        "src/middleware:src/middleware:src/middleware:src/middleware:src/middleware",
        "pages/_middleware:pages/_middleware:pages/_middleware:pages/_middleware:pages/_middleware",
    ];

    /// <summary>O que a sonda observa numa requisição, sem depender de rede (testável).</summary>
    public record Resposta(int Status, string? Location, bool EhNext);

    /// <summary>Faz uma requisição GET a um caminho, com ou sem o cabeçalho de bypass, e devolve o observado.</summary>
    public delegate Task<Resposta> Sonda(string aCaminho, string? aBypass, CancellationToken aCt);

    public async Task<ResultadoCheck> ExecutarAsync(Alvo aAlvo, HttpClient aClient, CancellationToken aCt = default)
    {
        using var handler = new HttpClientHandler
        {
            AllowAutoRedirect = false,   // precisamos ver o 3xx para o login, não segui-lo
            UseCookies = false,
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true
        };
        ProxySaida.AplicarEm(handler);
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("RadTestSecurity-Checagem/1.0");
        http.DefaultRequestHeaders.Add("X-RadTestSecurity", "checagem-controlada");
        var baseUrl = aAlvo.UrlBase.TrimEnd('/');

        Sonda sonda = async (caminho, bypass, ct) =>
        {
            var req = new HttpRequestMessage(HttpMethod.Get, baseUrl + (caminho.Length == 0 ? "/" : caminho));
            req.Headers.Accept.ParseAdd("text/html,application/json");
            if (bypass != null) req.Headers.TryAddWithoutValidation("x-middleware-subrequest", bypass);
            using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
            return new Resposta((int)resp.StatusCode, resp.Headers.Location?.ToString(), await PareceNextAsync(resp, ct));
        };

        try
        {
            return await AvaliarAsync(sonda, aCt);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException && !aCt.IsCancellationRequested)
        {
            return new(Codigo, Nome, Categoria, StatusControle.Pulado, $"Não consegui ler o alvo: {ex.GetBaseException().Message}");
        }
    }

    /// <summary>Lógica pura (recebe a sonda): detecta Next, acha uma rota protegida e tenta o bypass.</summary>
    public async Task<ResultadoCheck> AvaliarAsync(Sonda aSonda, CancellationToken aCt = default)
    {
        // 1) É Next.js? Só então a CVE-2025-29927 faz sentido.
        var raiz = await aSonda("", null, aCt);
        if (!raiz.EhNext)
            return new(Codigo, Nome, Categoria, StatusControle.Pulado,
                "O alvo não parece ser Next.js: o bypass do middleware (CVE-2025-29927) não se aplica.");

        // 2) Acha uma rota protegida (redireciona para login ou 401/403 sem sessão).
        // Prefere um caminho concreto (/admin, /dashboard…): a raiz costuma ter redirect próprio,
        // não da proteção do middleware. A raiz entra só como último recurso.
        string? rota = null; int statusBloqueado = 0;
        foreach (var c in _candidatos.Where(c => c.Length > 0))
        {
            aCt.ThrowIfCancellationRequested();
            var r = await aSonda(c, null, aCt);
            if (EhBloqueado(r.Status, r.Location)) { rota = c; statusBloqueado = r.Status; break; }
        }
        if (rota == null && EhBloqueado(raiz.Status, raiz.Location)) { rota = "/"; statusBloqueado = raiz.Status; }
        if (rota == null)
            return new(Codigo, Nome, Categoria, StatusControle.Pulado,
                "É Next.js, mas não achei uma rota protegida (redirect para login ou 401/403) para testar o bypass. " +
                "Se a área logada usa outro caminho, teste-a na Validação Inteligente com as credenciais de laboratório.");

        // 3) Repete a rota protegida com o cabeçalho do bypass
        foreach (var valor in _bypass)
        {
            aCt.ThrowIfCancellationRequested();
            var r = await aSonda(rota, valor, aCt);
            if (r.Status == 429) { await Task.Delay(1500, aCt); continue; }
            if (!EhBloqueado(r.Status, r.Location))   // deixou de bloquear → bypass funcionou
                return new(Codigo, Nome, Categoria, StatusControle.Falhou,
                    $"BRECHA: o middleware foi contornado. {rota} sem sessão responde {statusBloqueado}, " +
                    $"mas com o cabeçalho de bypass respondeu {r.Status}.",
                    $"x-middleware-subrequest: {valor} → HTTP {r.Status}",
                    "Atualize o Next.js (14.2.25+ / 15.2.3+). Não dependa só do middleware para autorizar: " +
                    "valide a sessão também na página (Server Component) e em cada rota de API. " +
                    "Se usa proxy/CDN, bloqueie o cabeçalho x-middleware-subrequest na entrada.");
        }

        return new(Codigo, Nome, Categoria, StatusControle.Passou,
            $"O middleware segurou: {rota} continuou bloqueado ({statusBloqueado}) mesmo com o cabeçalho x-middleware-subrequest (CVE-2025-29927).");
    }

    /// <summary>Sem sessão, a rota protege: redireciona para login, ou devolve 401/403.</summary>
    public static bool EhBloqueado(int aStatus, string? aLocation)
    {
        if (aStatus is 401 or 403) return true;
        if (aStatus is 301 or 302 or 303 or 307 or 308)
        {
            var dest = aLocation ?? "";
            return dest.Contains("login", StringComparison.OrdinalIgnoreCase)
                || dest.Contains("signin", StringComparison.OrdinalIgnoreCase)
                || dest.Contains("entrar", StringComparison.OrdinalIgnoreCase)
                || dest.Contains("auth", StringComparison.OrdinalIgnoreCase);
        }
        return false;
    }

    private static async Task<bool> PareceNextAsync(HttpResponseMessage aResp, CancellationToken aCt)
    {
        if (aResp.Headers.TryGetValues("x-powered-by", out var pw) && pw.Any(v => v.Contains("Next", StringComparison.OrdinalIgnoreCase))) return true;
        if (aResp.Headers.Any(h => h.Key.StartsWith("x-nextjs", StringComparison.OrdinalIgnoreCase))) return true;
        if (aResp.Headers.TryGetValues("Link", out var link) && link.Any(v => v.Contains("/_next/", StringComparison.OrdinalIgnoreCase))) return true;
        if (aResp.Headers.Vary.Any(v => v.Contains("next-router", StringComparison.OrdinalIgnoreCase))) return true;
        var tipo = aResp.Content.Headers.ContentType?.MediaType ?? "";
        if (tipo.Contains("html"))
        {
            var corpo = await aResp.Content.ReadAsStringAsync(aCt);
            return corpo.Contains("/_next/", StringComparison.OrdinalIgnoreCase)
                || corpo.Contains("__NEXT_DATA__", StringComparison.Ordinal);
        }
        return false;
    }
}

// ============================================================
// FACTORY / REGISTRY
// ============================================================

public static class CheckRuleRegistry
{
    public static List<ICheckRule> ObterTodos() =>
    [
        new HttpsCheck(),
        new CertificadoCheck(),
        new RedirectHttpCheck(),
        new XContentTypeOptionsCheck(),
        new XFrameOptionsCheck(),
        new ReferrerPolicyCheck(),
        new CspCheck(),
        new HstsCheck(),
        new XPoweredByCheck(),
        new CorsCheck(),
        new HealthEndpointCheck(),
        new AuthRequired401Check(),
        new TokenInvalido401Check(),
        new MetodoNaoPermitido405Check(),
        new BodyInvalido400Check(),
        new RateLimitCheck(),
        new PathTraversalCheck(),
        new OpenRedirectCheck(),
        new LfiCheck(),
        new ErroVerbosoCheck(),
        new PaginaAutenticadaRedirectCheck(),
        new StorageTokenCheck(),
        new StaticCacheCheck(),
        new LoginSemEnumeracaoCheck(),
        new HealthStatusCodeCheck(),
        new FrontModoDevCheck(),
        new PoolIsoladoCheck(),
        new AppSettingsExpostoCheck(),
        new SwaggerExpostoCheck(),
        new MiddlewareBypassCheck()
    ];

    public static List<ICheckRule> ObterPorCodigos(IEnumerable<string> aCodigos)
    {
        var todos = ObterTodos();
        return todos.Where(r => aCodigos.Contains(r.Codigo)).ToList();
    }
}
