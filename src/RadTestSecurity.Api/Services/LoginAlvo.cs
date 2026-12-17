using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Services;

/// <summary>Sessão obtida no alvo com a credencial de laboratório. O valor nunca vai para log nem para o banco.</summary>
public record SessaoAlvo(string Cabecalho, string Valor, string RotaLogin)
{
    public override string ToString() => $"{Cabecalho}: *** (via {RotaLogin})";
}

/// <summary>
/// Entra no alvo com a credencial de laboratório (usado pelo SQLi Lab e pelo DAST).
/// Tenta as rotas de login cadastradas e alguns formatos de corpo comuns; para na primeira recusa (401/403)
/// para não bloquear a conta por excesso de tentativas.
/// </summary>
public static partial class LoginAlvo
{
    // Ordem por probabilidade: username/password e email/password cobrem a maioria das APIs.
    private static readonly (string Usuario, string Senha)[] _formatos =
        [("username", "password"), ("email", "password"), ("usuario", "senha"), ("email", "senha"), ("login", "senha")];

    [GeneratedRegex(@"(login|signin|sign-in|entrar|auth/token|/token)$", RegexOptions.IgnoreCase)]
    private static partial Regex CaminhoDeLogin();

    [GeneratedRegex(@"""(?:token|accessToken|access_token|jwt|idToken|id_token)""\s*:\s*""([^""]{20,})""", RegexOptions.IgnoreCase)]
    private static partial Regex TokenNoJson();

    public static List<string> RotasDeLogin(Alvo aAlvo) =>
        aAlvo.Rotas
            .Where(r => r.Metodo.Equals("POST", StringComparison.OrdinalIgnoreCase) && CaminhoDeLogin().IsMatch(r.Caminho.TrimEnd('/')))
            .Select(r => "/" + r.Caminho.Trim().TrimStart('/'))
            .Append("/api/auth/login")
            .Distinct(StringComparer.OrdinalIgnoreCase)
            // logins especiais (suporte, cliente final) por último
            .OrderBy(c => c.Contains("suporte", StringComparison.OrdinalIgnoreCase) || c.Contains("customer", StringComparison.OrdinalIgnoreCase) ? 1 : 0)
            .Take(3)
            .ToList();

    public static async Task<SessaoAlvo?> EntrarAsync(
        HttpClient aHttp, Alvo aAlvo, string aUsuario, string aSenha, ILogger aLogger, CancellationToken aCt = default)
    {
        var urlBase = aAlvo.BaseRotas;

        // Modo-teste de homologação: se o alvo tem header+token configurados, manda o header secreto.
        // Assim o app-alvo (só em homolog) pula captcha e o portão de versão (428), e o header acompanha
        // TANTO o login QUANTO as requisições seguintes (que também passam pelo portão). Nunca logar o valor.
        if (!string.IsNullOrWhiteSpace(aAlvo.ModoTesteHeaderNome) && !string.IsNullOrWhiteSpace(aAlvo.ModoTesteToken))
        {
            var nomeHeader = aAlvo.ModoTesteHeaderNome.Trim();
            aHttp.DefaultRequestHeaders.Remove(nomeHeader);
            aHttp.DefaultRequestHeaders.Add(nomeHeader, aAlvo.ModoTesteToken);
            aLogger.LogInformation("Modo-teste de homologação ativo para o alvo {Alvo}: enviando header {Header} (valor omitido)", aAlvo.Nome, nomeHeader);
        }

        foreach (var rota in RotasDeLogin(aAlvo))
        {
            foreach (var (campoUsuario, campoSenha) in _formatos)
            {
                HttpResponseMessage resp;
                var corpo = JsonSerializer.Serialize(new Dictionary<string, string> { [campoUsuario] = aUsuario, [campoSenha] = aSenha });
                try
                {
                    resp = await PostarComEsperaAsync(aHttp, urlBase + rota, corpo, aCt);
                }
                catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
                {
                    aLogger.LogWarning("Login no alvo {Alvo} falhou em {Rota}: {Erro}", aAlvo.Nome, rota, ex.GetBaseException().Message);
                    break;
                }

                using (resp)
                {
                    var status = (int)resp.StatusCode;
                    if (resp.IsSuccessStatusCode)
                    {
                        var json = await resp.Content.ReadAsStringAsync(aCt);
                        if (TokenNoJson().Match(json) is { Success: true } m)
                            return new SessaoAlvo("Authorization", "Bearer " + m.Groups[1].Value, rota);
                        var cookies = resp.Headers.TryGetValues("Set-Cookie", out var sc)
                            ? string.Join("; ", sc.Select(c => c.Split(';')[0]).Where(c => c.Contains('=')))
                            : "";
                        if (cookies.Length > 0)
                            return new SessaoAlvo("Cookie", cookies, rota);
                        aLogger.LogWarning("Login no alvo {Alvo} via {Rota} respondeu {Status}, mas sem token nem cookie", aAlvo.Nome, rota, status);
                        return null;
                    }
                    if (resp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden)
                    {
                        // A rota entendeu o pedido e recusou a credencial: não insiste (evita bloquear a conta)
                        aLogger.LogWarning("Alvo {Alvo} recusou a credencial de laboratório em {Rota} ({Status})", aAlvo.Nome, rota, status);
                        return null;
                    }
                    if (resp.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.MethodNotAllowed)
                        break;  // essa rota não existe: tenta a próxima
                    if (status == 429)
                    {
                        // Já esperamos o Retry-After uma vez e ainda está limitado: insistir só queima a janela
                        aLogger.LogWarning("Alvo {Alvo} limitou as requisições (429) no login em {Rota}; parei para não exceder o limite", aAlvo.Nome, rota);
                        return null;
                    }
                    // 400/415/422/500: provavelmente outro formato de corpo
                }
            }
        }
        aLogger.LogWarning("Não consegui entrar no alvo {Alvo} com a credencial de laboratório", aAlvo.Nome);
        return null;
    }

    /// <summary>POST que respeita o limite do alvo: no 429 espera o Retry-After (até 15 s) e tenta de novo uma vez.</summary>
    private static async Task<HttpResponseMessage> PostarComEsperaAsync(HttpClient aHttp, string aUrl, string aCorpo, CancellationToken aCt)
    {
        Task<HttpResponseMessage> Enviar() =>
            aHttp.PostAsync(aUrl, new StringContent(aCorpo, Encoding.UTF8, "application/json"), aCt);

        var resp = await Enviar();
        if ((int)resp.StatusCode != 429) return resp;

        var espera = resp.Headers.RetryAfter?.Delta
                     ?? (resp.Headers.RetryAfter?.Date is { } quando ? quando - DateTimeOffset.UtcNow : (TimeSpan?)null)
                     ?? TimeSpan.FromSeconds(5);
        resp.Dispose();
        if (espera < TimeSpan.Zero) espera = TimeSpan.Zero;
        if (espera > TimeSpan.FromSeconds(15)) espera = TimeSpan.FromSeconds(15);
        await Task.Delay(espera, aCt);
        return await Enviar();
    }
}
