using System.Net.Http.Headers;
using System.Text.Json;
using System.Text.RegularExpressions;
using RadTestSecurity.Api.Dtos;
using RadTestSecurity.Api.Models;

namespace RadTestSecurity.Api.Services;

public class RotaDiscoveryService(CredencialLabProtector? aProtector = null, ILogger<RotaDiscoveryService>? aLogger = null)
{
    public async Task<(string? Fonte, List<AlvoRotaCreateDto> Rotas, string Mensagem, List<TentativaDescobertaDto> Tentativas)>
        DescobrirAsync(Alvo aAlvo)
    {
        var tentativas = new List<TentativaDescobertaDto>();
        using var handler = new HttpClientHandler
        {
            UseCookies = false,
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true
        };
        ProxySaida.AplicarEm(handler);
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(12) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("RadTestSecurity-RotaDiscovery/1.0");
        http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("text/html"));

        // Área logada (painel admin, Next.js com middleware de login): sem entrar, o front só mostra a tela de login.
        // Com a credencial de laboratório, a sessão vai em todos os pedidos e a descoberta lê as páginas de dentro.
        var sessao = await EntrarAsync(http, aAlvo);
        if (sessao != null)
        {
            http.DefaultRequestHeaders.TryAddWithoutValidation(sessao.Cabecalho, sessao.Valor);
            tentativas.Add(new TentativaDescobertaDto(aAlvo.BaseRotas + sessao.RotaLogin, 200, $"Login de laboratório ok ({sessao.Cabecalho})"));
        }
        var semCredencial = string.IsNullOrWhiteSpace(aAlvo.CredencialLabUsuario) || string.IsNullOrWhiteSpace(aAlvo.CredencialLabSenhaHash);
        var avisoLogin = sessao != null ? " Li o front com o login de laboratório."
            : semCredencial
                ? " A área depois do login não é lida sem a credencial de laboratório: cadastre o Perfil A no alvo e descubra de novo."
                : " A credencial de laboratório não entrou no alvo: a área logada ficou de fora. Confira usuário e senha no cadastro do alvo.";

        var bases = MontarBases(aAlvo);
        foreach (var url in MontarUrls(bases, aAlvo.SwaggerUrl))
        {
            var (ok, rotas, detalhe) = await TentarContratoAsync(http, url);
            tentativas.Add(new TentativaDescobertaDto(url, ok ? 200 : ExtrairStatus(detalhe), detalhe));
            if (ok && rotas.Count > 0)
                return (url, rotas, $"Contrato OpenAPI lido em {url} ({rotas.Count} operação(ões)).", tentativas);
        }

        string? apiPublica = null;
        foreach (var raiz in bases)
        {
            apiPublica = await LerApiPublicaDoFrontAsync(http, raiz, tentativas);
            if (!string.IsNullOrWhiteSpace(apiPublica))
                break;
        }

        if (!string.IsNullOrWhiteSpace(apiPublica))
        {
            foreach (var url in MontarUrls([apiPublica.TrimEnd('/')], null))
            {
                var (ok, rotas, detalhe) = await TentarContratoAsync(http, url);
                tentativas.Add(new TentativaDescobertaDto(url, ok ? 200 : ExtrairStatus(detalhe), detalhe));
                if (ok && rotas.Count > 0)
                    return (url, rotas, $"Contrato lido na API pública do front ({url}).", tentativas);
            }
        }

        // Sem contrato aberto (comum fora de Development, ou Swagger protegido): lê o JavaScript do front
        var swaggerProtegido = tentativas.Any(t => t.Status is 401 or 403);
        var front = await DescobrirNoFrontAsync(http, bases, tentativas);

        // O front chama uma API em outro endereço (ex.: Vite em :5191 → API .NET em :5065): o contrato costuma estar lá
        foreach (var api in front.ApisExternas.Take(3))
        {
            foreach (var url in MontarUrls([api], null))
            {
                var (ok, rotas, detalhe) = await TentarContratoAsync(http, url);
                tentativas.Add(new TentativaDescobertaDto(url, ok ? 200 : ExtrairStatus(detalhe), detalhe));
                if (ok && rotas.Count > 0)
                    return (url, rotas,
                        $"{aAlvo.Nome}: {aAlvo.UrlBase} é o front. Ele chama a API em {api}, e o contrato OpenAPI dela " +
                        $"foi lido em {url} ({rotas.Count} operação(ões)). Os testes usam a URL base do alvo: se o front " +
                        $"não repassa as chamadas para {api} (proxy), troque a URL base do alvo para {api}. " +
                        $"Para não depender da descoberta, preencha Swagger URL com {url}.",
                        tentativas);
            }
        }

        if (front.Rotas.Count > 0)
        {
            var msgFront = $"{aAlvo.Nome}: sem Swagger aberto" +
                           (swaggerProtegido ? " (ele existe, mas pede login: 401/403)" : "") +
                           $". Li o JavaScript do front ({front.Paginas} página(s), {front.Scripts} script(s)) e achei " +
                           $"{front.Rotas.Count} rota(s) de API ({front.Confirmadas} confirmada(s) com GET" +
                           (front.Presumidas > 0 ? $", {front.Presumidas} sem confirmação porque a API pede login para qualquer caminho" : "") + "). " +
                           "Elas entram SEM permissão de ataque e de carga: revise e marque as que podem ser testadas.";
            if (front.NaoConfirmadas > 0)
                msgFront += $" {front.NaoConfirmadas} caminho(s) parecido(s) com API não foram confirmados e ficaram de fora.";
            if (front.ApisExternas.Count > 0)
                msgFront += $" O front também chama API em outro endereço ({string.Join(", ", front.ApisExternas.Take(2))}): cadastre como outro alvo.";
            msgFront += " Chamadas feitas só no servidor (SSR) não aparecem no JavaScript." + avisoLogin;
            return (sessao != null ? "Front (JavaScript, com login)" : "Front (JavaScript)", front.Rotas, msgFront, tentativas);
        }

        var ehFront = tentativas.Any(t =>
            t.Detalhe.Contains("Next.js", StringComparison.OrdinalIgnoreCase)
            || t.Detalhe.Contains("front HTML", StringComparison.OrdinalIgnoreCase));

        var msg = ehFront
            ? $"{aAlvo.Nome}: a URL {aAlvo.UrlBase} é o front (Next.js), não o contrato da API. " +
              "Não há swagger.json neste host. Informe a URL da API (ou do swagger.json) no campo Swagger do alvo " +
              "e descubra de novo. Para incluir na mão, use só o caminho (ex.: /api/chamadas), não a URL completa."
            : $"{aAlvo.Nome}: nenhum OpenAPI/Swagger em {aAlvo.UrlBase}. " +
              "Preencha Swagger URL no alvo ou cadastre as rotas na mão (caminho relativo).";

        if (apiPublica == "")
            msg += " O front publicou apiPublicBaseUrl vazio — a API não está exposta nesta página.";

        return (null, [], msg + avisoLogin, tentativas);
    }

    private async Task<SessaoAlvo?> EntrarAsync(HttpClient aHttp, Alvo aAlvo)
    {
        if (aProtector == null || string.IsNullOrWhiteSpace(aAlvo.CredencialLabUsuario) || string.IsNullOrWhiteSpace(aAlvo.CredencialLabSenhaHash))
            return null;
        var senha = aProtector.Revelar(aAlvo.CredencialLabSenhaHash);
        if (senha == null) return null;
        try
        {
            return await LoginAlvo.EntrarAsync(aHttp, aAlvo, aAlvo.CredencialLabUsuario!, senha,
                (ILogger?)aLogger ?? Microsoft.Extensions.Logging.Abstractions.NullLogger.Instance);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException) { return null; }
    }

    // ============================================================
    // DESCOBERTA PELO JAVASCRIPT DO FRONT
    // ============================================================

    private const int MaxPaginas = 25;
    private const int MaxScripts = 400;   // Vite em modo dev serve um arquivo por módulo do fonte
    private const int MaxSondas = 200;
    private const long MaxBytesTotal = 40L * 1024 * 1024;
    private const long MaxBytesArquivo = 8L * 1024 * 1024;

    private record ResultadoFront(
        List<AlvoRotaCreateDto> Rotas, int Paginas, int Scripts, int Confirmadas, int Presumidas, int NaoConfirmadas, List<string> ApisExternas);

    private static async Task<ResultadoFront> DescobrirNoFrontAsync(
        HttpClient aHttp, List<string> aBases, List<TentativaDescobertaDto> aTentativas)
    {
        if (!Uri.TryCreate(aBases[0], UriKind.Absolute, out var inicial))
            return new([], 0, 0, 0, 0, 0, []);
        var raiz = new Uri(inicial.GetLeftPart(UriPartial.Authority) + "/");

        var paginas = new Queue<Uri>([inicial, raiz]);
        var paginasVistas = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var paginasHtml = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var scripts = new Queue<Uri>();
        var scriptsVistos = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var candidatos = new HashSet<CandidatoRota>();
        var prefixos = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var apisExternas = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long bytes = 0;
        int lidasPaginas = 0, lidosScripts = 0;

        void Analisar(string aConteudo)
        {
            foreach (var c in RotasDoFront.Extrair(aConteudo)) candidatos.Add(c);
            foreach (var p in RotasDoFront.Prefixos(aConteudo)) prefixos[p] = prefixos.GetValueOrDefault(p) + 1;
            foreach (var a in RotasDoFront.ApisAbsolutas(aConteudo))
                if (Uri.TryCreate(a, UriKind.Absolute, out var ua) && !ua.Authority.Equals(raiz.Authority, StringComparison.OrdinalIgnoreCase))
                    apisExternas.Add(ua.GetLeftPart(UriPartial.Authority));
        }

        void EnfileirarScript(Uri u)
        {
            var chave = u.GetLeftPart(UriPartial.Path);
            if (scriptsVistos.Add(chave)) scripts.Enqueue(u);
        }

        while (bytes < MaxBytesTotal && (scripts.Count > 0 || paginas.Count > 0))
        {
            if (scripts.Count > 0)
            {
                var s = scripts.Dequeue();
                if (lidosScripts >= MaxScripts) continue;
                var js = await BaixarTextoAsync(aHttp, s);
                if (js == null) continue;
                lidosScripts++;
                bytes += js.Length;
                Analisar(js);
                foreach (var u in RotasDoFront.ScriptsDoJs(js, s)) EnfileirarScript(u);

                // Rotas de página (sem /api) viram páginas para seguir: cada uma traz seus próprios chunks
                foreach (var c in candidatos.Where(c => !c.Api && c.Metodo == "GET" && !c.Caminho.Contains('{')).ToList())
                {
                    if (paginasVistas.Count + paginas.Count >= MaxPaginas * 2) break;
                    if (!RotasDoFront.EhArriscado(c.Caminho) && Uri.TryCreate(raiz, c.Caminho, out var pu)
                        && !paginasVistas.Contains(pu.AbsoluteUri) && !paginas.Any(p => p == pu))
                        paginas.Enqueue(pu);
                }
                continue;
            }

            var pagina = paginas.Dequeue();
            if (lidasPaginas >= MaxPaginas || !paginasVistas.Add(pagina.AbsoluteUri)) continue;
            var htmlBruto = await BaixarTextoAsync(aHttp, pagina, aSoHtml: true);
            if (htmlBruto == null) continue;
            // Next.js (App Router) embute links e chunks no payload RSC com aspas escapadas: \"/admin/clientes\"
            var html = htmlBruto.Replace("\\\"", "\"");
            lidasPaginas++;
            paginasHtml.Add("/" + pagina.AbsolutePath.Trim('/'));
            bytes += html.Length;
            Analisar(html);
            foreach (var u in RotasDoFront.ScriptsDoHtml(html, pagina)) EnfileirarScript(u);
        }

        aTentativas.Add(new TentativaDescobertaDto(raiz.AbsoluteUri, lidosScripts > 0 ? 200 : 0,
            $"JavaScript do front: {lidasPaginas} página(s), {lidosScripts} script(s), {candidatos.Count} caminho(s) candidatos" +
            (prefixos.Keys.Any(PrefixoDeApi) ? $", prefixo da API: {string.Join(" ", prefixos.Where(p => PrefixoDeApi(p.Key)).OrderByDescending(p => p.Value).Take(2).Select(p => p.Key))}" : "")));

        // 1) Caminhos explícitos de API: entram direto
        var prefixosApi = prefixos.Keys.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var rotas = candidatos
            .Where(c => c.Api && !prefixosApi.Contains(c.Caminho) && c.Caminho is not ("/api" or "/rest" or "/graphql"))
            .Select(c => (c.Metodo, c.Caminho))
            .ToHashSet();
        var presumidas = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var confirmadas = 0;
        var naoConfirmadas = 0;

        // 2) Caminhos relativos (o wrapper do front cola o prefixo): confirma com GET, comparando com um caminho inexistente.
        //    Páginas do front que já responderam HTML ficam de fora.
        var relativos = candidatos.Where(c => !c.Api && !paginasHtml.Contains(c.Caminho)).ToList();
        var listaPrefixos = prefixos.Where(p => PrefixoDeApi(p.Key))
            .OrderByDescending(p => p.Value).Select(p => p.Key).Take(2).ToList();
        if (listaPrefixos.Count == 0) listaPrefixos.Add("");

        var aceitos = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase); // relativo → caminho completo
        if (relativos.Count > 0)
        {
            var distintos = relativos.Select(c => c.Caminho).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            foreach (var prefixo in listaPrefixos)
            {
                var linhaBase = await SondarAsync(aHttp, new Uri(raiz, $"{prefixo}/rad-inexistente-{Guid.NewGuid():N}"));
                var pendentes = distintos.Where(c => !aceitos.ContainsKey(c)
                    && !rotas.Any(r => r.Caminho.Equals(prefixo + c, StringComparison.OrdinalIgnoreCase))).ToList();

                if (linhaBase.Status is 401 or 403)
                {
                    // A API responde 401/403 para qualquer caminho (bom!), então não dá para confirmar sem login.
                    // Entram os caminhos com cara de recurso ou chamados com POST/PUT/PATCH/DELETE.
                    foreach (var c in pendentes.Where(c => CaminhoDeApiPorNome(c)
                                 || relativos.Any(r => r.Caminho.Equals(c, StringComparison.OrdinalIgnoreCase) && r.Metodo != "GET")))
                    {
                        aceitos[c] = prefixo + c;
                        presumidas.Add(prefixo + c);
                    }
                    continue;
                }

                using var limite = new SemaphoreSlim(4);
                var ok = new System.Collections.Concurrent.ConcurrentBag<string>();
                await Task.WhenAll(pendentes.Where(c => !RotasDoFront.EhArriscado(c)).Take(MaxSondas).Select(async c =>
                {
                    await limite.WaitAsync();
                    try
                    {
                        var resp = await SondarAsync(aHttp, new Uri(raiz, (prefixo + c).Replace("{id}", "1")));
                        if (PareceApi(resp, linhaBase)) ok.Add(c);
                    }
                    finally { limite.Release(); }
                }));
                foreach (var c in ok) { aceitos[c] = prefixo + c; confirmadas++; }
            }

            foreach (var (relativo, completo) in aceitos)
                foreach (var metodo in relativos.Where(r => r.Caminho.Equals(relativo, StringComparison.OrdinalIgnoreCase))
                             .Select(r => r.Metodo).DefaultIfEmpty("GET").Distinct())
                    rotas.Add((metodo, completo));

            naoConfirmadas = distintos.Count(c => CaminhoDeApiPorNome(c) && !aceitos.ContainsKey(c));
        }

        var dtos = rotas
            .OrderBy(r => r.Caminho, StringComparer.OrdinalIgnoreCase).ThenBy(r => r.Metodo)
            .Take(500)
            .Select(r => new AlvoRotaCreateDto(r.Metodo, r.Caminho, EhPublica(r.Caminho) ? "Publica" : "Autenticada",
                PermiteCarga: false, PermiteAtaque: false,
                Descricao: presumidas.Contains(r.Caminho)
                    ? $"Descoberta no JavaScript do front (não confirmada: a API pede login para qualquer caminho) · {r.Metodo} {r.Caminho}"
                    : $"Descoberta no JavaScript do front · {r.Metodo} {r.Caminho}"))
            .ToList();

        return new(dtos, lidasPaginas, lidosScripts, confirmadas, presumidas.Count, naoConfirmadas, apisExternas.ToList());
    }

    private static bool PrefixoDeApi(string aPrefixo) =>
        Regex.IsMatch(aPrefixo, @"(^|/)(api|rest|graphql|odata|services?|backend|gateway|v\d+)(/|$)", RegexOptions.IgnoreCase);

    /// <summary>Heurística só para a contagem de "não confirmados": caminhos com cara de recurso (não de página).</summary>
    private static bool CaminhoDeApiPorNome(string aCaminho) =>
        aCaminho.Contains("{id}") || aCaminho.Count(ch => ch == '/') >= 2;

    private static bool PareceApi((int Status, string Tipo) aResp, (int Status, string Tipo) aBase)
    {
        if (aResp.Status == 0 || aResp.Status == 404) return false;
        if (aResp.Status == aBase.Status && aResp.Tipo == aBase.Tipo) return false;   // responde igual a um caminho que não existe
        var json = aResp.Tipo.Contains("json");
        return aResp.Status is 401 or 403 or 405 || (json && aResp.Status is >= 200 and < 300 or 400 or 422 or 500);
    }

    private static async Task<(int Status, string Tipo)> SondarAsync(HttpClient aHttp, Uri aUrl)
    {
        try
        {
            using var res = await EnviarComEsperaAsync(aHttp, () =>
            {
                var req = new HttpRequestMessage(HttpMethod.Get, aUrl);
                req.Headers.Accept.Clear();
                req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                return req;
            });
            return ((int)res.StatusCode, res.Content.Headers.ContentType?.MediaType ?? "");
        }
        catch { return (0, ""); }
    }

    /// <summary>
    /// GET com respeito ao limite de requisições do site: no 429 espera o Retry-After (até 15 s) e tenta de novo uma vez.
    /// </summary>
    private static async Task<HttpResponseMessage> EnviarComEsperaAsync(HttpClient aHttp, Func<HttpRequestMessage> aCriar)
    {
        var res = await aHttp.SendAsync(aCriar(), HttpCompletionOption.ResponseHeadersRead);
        if ((int)res.StatusCode != 429) return res;
        var espera = res.Headers.RetryAfter?.Delta
                     ?? (res.Headers.RetryAfter?.Date is { } quando ? quando - DateTimeOffset.UtcNow : (TimeSpan?)null)
                     ?? TimeSpan.FromSeconds(5);
        res.Dispose();
        await Task.Delay(espera < TimeSpan.Zero ? TimeSpan.FromSeconds(1) : espera > TimeSpan.FromSeconds(15) ? TimeSpan.FromSeconds(15) : espera);
        return await aHttp.SendAsync(aCriar(), HttpCompletionOption.ResponseHeadersRead);
    }

    private static async Task<string?> BaixarTextoAsync(HttpClient aHttp, Uri aUrl, bool aSoHtml = false)
    {
        try
        {
            using var res = await EnviarComEsperaAsync(aHttp, () =>
            {
                var req = new HttpRequestMessage(HttpMethod.Get, aUrl);
                req.Headers.Accept.Clear();
                req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(aSoHtml ? "text/html" : "*/*"));
                return req;
            });
            if (!res.IsSuccessStatusCode) return null;
            if (res.Content.Headers.ContentLength > MaxBytesArquivo) return null;
            var tipo = res.Content.Headers.ContentType?.MediaType ?? "";
            if (aSoHtml ? !tipo.Contains("html") : tipo.Contains("html")) return null;
            var texto = await res.Content.ReadAsStringAsync();
            return texto.Length > MaxBytesArquivo ? null : texto;
        }
        catch { return null; }
    }

    internal static List<string> MontarBases(Alvo aAlvo)
    {
        var raw = aAlvo.UrlBase.Trim().TrimEnd('/');
        var lista = new List<string> { raw };
        if (Uri.TryCreate(raw, UriKind.Absolute, out var uri) && !string.IsNullOrEmpty(uri.AbsolutePath) && uri.AbsolutePath != "/")
            lista.Add(uri.GetLeftPart(UriPartial.Authority));
        return lista.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    internal static List<string> MontarUrls(IEnumerable<string> aBases, string? aSwaggerUrl)
    {
        var lista = new List<string>();
        if (!string.IsNullOrWhiteSpace(aSwaggerUrl))
        {
            var swagger = aSwaggerUrl.Trim();
            lista.Add(swagger.StartsWith("http", StringComparison.OrdinalIgnoreCase)
                ? swagger
                : aBases.First().TrimEnd('/') + (swagger.StartsWith('/') ? swagger : "/" + swagger));
        }

        foreach (var b in aBases)
        {
            lista.AddRange(
            [
                $"{b}/swagger/v1/swagger.json",
                $"{b}/swagger/v1/openapi.json",
                $"{b}/openapi/v1.json",
                $"{b}/swagger.json",
                $"{b}/v1/swagger.json",
                $"{b}/api/swagger/v1/swagger.json",
                $"{b}/swagger/index.html"
            ]);
        }

        return lista.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static async Task<(bool Ok, List<AlvoRotaCreateDto> Rotas, string Detalhe)> TentarContratoAsync(
        HttpClient aHttp, string aUrl)
    {
        try
        {
            using var res = await aHttp.GetAsync(aUrl);
            var corpo = await res.Content.ReadAsStringAsync();
            var status = (int)res.StatusCode;
            var ct = res.Content.Headers.ContentType?.MediaType ?? "";

            if (status is < 200 or >= 300)
                return (false, [], $"HTTP {status}");

            if (aUrl.Contains("index.html", StringComparison.OrdinalIgnoreCase) || ct.Contains("html"))
            {
                var jsonUrl = ExtrairUrlSwaggerDoHtml(corpo, aUrl);
                var tipo = corpo.Contains("Next.js", StringComparison.OrdinalIgnoreCase) ? "front HTML Next.js" : "HTML";
                if (jsonUrl == null)
                    return (false, [], $"{tipo} sem link para swagger.json");
                return await TentarContratoAsync(aHttp, jsonUrl);
            }

            var rotas = ParseOpenApi(corpo);
            return rotas.Count > 0
                ? (true, rotas, $"{rotas.Count} operação(ões)")
                : (false, [], "JSON sem paths OpenAPI");
        }
        catch (Exception ex)
        {
            return (false, [], ex.GetBaseException().Message);
        }
    }

    private static async Task<string?> LerApiPublicaDoFrontAsync(
        HttpClient aHttp, string aRaiz, List<TentativaDescobertaDto> aTentativas)
    {
        try
        {
            using var res = await aHttp.GetAsync(aRaiz + "/");
            var corpo = await res.Content.ReadAsStringAsync();
            var status = (int)res.StatusCode;
            var next = corpo.Contains("Next.js", StringComparison.OrdinalIgnoreCase)
                       || res.Headers.Contains("x-nextjs-cache")
                       || res.Headers.TryGetValues("X-Powered-By", out var pw) && pw.Any(v => v.Contains("Next", StringComparison.OrdinalIgnoreCase));

            var match = Regex.Match(corpo, @"apiPublicBaseUrl""\s*:\s*""([^""]*)""");
            if (!match.Success)
                match = Regex.Match(corpo, @"apiPublicBaseUrl\\"":\s*\\""([^\\""]*)\\""");

            string? api = match.Success ? match.Groups[1].Value : null;
            var detalhe = next ? "front HTML Next.js" : "HTML";
            if (api != null)
                detalhe += string.IsNullOrEmpty(api) ? " · apiPublicBaseUrl vazio" : $" · apiPublicBaseUrl={api}";
            aTentativas.Add(new TentativaDescobertaDto(aRaiz + "/", status, detalhe));
            return api;
        }
        catch (Exception ex)
        {
            aTentativas.Add(new TentativaDescobertaDto(aRaiz + "/", 0, ex.GetBaseException().Message));
            return null;
        }
    }

    private static string? ExtrairUrlSwaggerDoHtml(string aHtml, string aPagina)
    {
        var m = Regex.Match(aHtml, @"url:\s*[""']([^""']+swagger\.json)[""']", RegexOptions.IgnoreCase);
        if (!m.Success) return null;
        var found = m.Groups[1].Value;
        if (found.StartsWith("http", StringComparison.OrdinalIgnoreCase)) return found;
        if (Uri.TryCreate(new Uri(aPagina), found, out var abs)) return abs.ToString();
        return found;
    }

    private static List<AlvoRotaCreateDto> ParseOpenApi(string aJson)
    {
        var rotas = new List<AlvoRotaCreateDto>();
        using var doc = JsonDocument.Parse(aJson);
        if (!doc.RootElement.TryGetProperty("paths", out var paths))
            return rotas;

        foreach (var pathProp in paths.EnumerateObject())
        {
            var caminho = pathProp.Name;
            if (string.IsNullOrWhiteSpace(caminho)) continue;
            if (!caminho.StartsWith('/')) caminho = "/" + caminho;

            foreach (var metodoProp in pathProp.Value.EnumerateObject())
            {
                var metodo = metodoProp.Name.ToUpperInvariant();
                if (metodo is not ("GET" or "POST" or "PUT" or "DELETE" or "PATCH"))
                    continue;

                var summary = metodoProp.Value.TryGetProperty("summary", out var s)
                    ? s.GetString()
                    : null;
                var ehPublica = EhPublica(caminho);
                var permiteAtaque = !EhInfra(caminho);

                rotas.Add(new AlvoRotaCreateDto(
                    metodo,
                    caminho,
                    ehPublica ? "Publica" : "Autenticada",
                    PermiteCarga: metodo == "GET" && !EhInfra(caminho),
                    PermiteAtaque: permiteAtaque,
                    Descricao: string.IsNullOrWhiteSpace(summary)
                        ? $"Descoberta no ambiente · {metodo} {caminho}"
                        : summary));
            }
        }

        return rotas;
    }

    private static bool EhInfra(string aCaminho)
    {
        var p = aCaminho.ToLowerInvariant();
        return p.Contains("swagger") || p.Contains("openapi") || p.Contains("health")
               || p.Contains("hangfire") || p == "/";
    }

    private static bool EhPublica(string aCaminho)
    {
        var p = aCaminho.ToLowerInvariant();
        return p.Contains("/health") || p.Contains("/login") || p.Contains("/auth")
               || p.Contains("swagger") || p == "/";
    }

    private static int ExtrairStatus(string aDetalhe)
    {
        if (aDetalhe.StartsWith("HTTP ") && int.TryParse(aDetalhe.AsSpan(5, 3), out var n))
            return n;
        return 0;
    }
}
