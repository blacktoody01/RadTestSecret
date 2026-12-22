using System.Net.Http.Headers;
using System.Text.RegularExpressions;
using RadTestSecurity.Api.Connectors;
using RadTestSecurity.Api.Dtos;
using RadTestSecurity.Api.Repositories;

namespace RadTestSecurity.Api.Services;

public interface IProvaNavegadorService
{
    Task<ProvaNavegadorDto> ExecutarAsync(int aAlvoId, CancellationToken aCt);
}

public class ProvaNavegadorService(
    IAlvoRepository aAlvoRepo,
    ConectorFactory aConectores) : IProvaNavegadorService
{
    private static readonly (string Nome, string Esperado, string Impacto)[] HeadersAlvo =
    [
        ("X-Content-Type-Options", "nosniff", "Sem isso o browser pode executar arquivo como script em {alvo}."),
        ("X-Frame-Options", "DENY ou SAMEORIGIN", "Sem isso a tela pode ser embutida em iframe (clickjacking)."),
        ("Content-Security-Policy", "política presente", "Sem CSP um script extra controla a tela do operador."),
        ("Referrer-Policy", "strict-origin-when-cross-origin", "Sem o header a URL pode vazar para sites de terceiros."),
    ];

    public async Task<ProvaNavegadorDto> ExecutarAsync(int aAlvoId, CancellationToken aCt)
    {
        var alvo = await aAlvoRepo.BuscarPorIdAsync(aAlvoId)
            ?? throw new KeyNotFoundException($"Alvo {aAlvoId} não encontrado.");

        using var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true
        };
        ProxySaida.AplicarEm(handler);
        using var http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(12) };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("RadTestSecurity-ProvaNavegador/1.0");
        http.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("*/*"));

        var urlBase = alvo.BaseRotas;
        var pagina = await TentarPaginaAsync(http, urlBase, aCt);
        var headers = AvaliarHeaders(pagina.Todos, alvo.Nome);

        var caminhos = RotasGet(alvo);
        var rotas = new List<RotaProvaDto>();
        foreach (var caminho in caminhos)
            rotas.Add(await ProvarGetAsync(http, urlBase, caminho, aCt));

        var headersCriticosAusentes = headers.Count(h =>
            !h.Presente && (h.Nome is "X-Content-Type-Options" or "X-Frame-Options" or "Content-Security-Policy"));
        var leuDado = rotas.Count(r => r.LeuDado);
        var podePromover = headersCriticosAusentes == 0 && leuDado == 0;

        var resumo = headersCriticosAusentes > 0
            ? $"{headersCriticosAusentes} header(s) de segurança ausente(s) na página {pagina.Url}."
            : "Headers críticos presentes na página.";
        resumo += leuDado > 0
            ? $" A API devolveu dado sem JWT em {leuDado} rota(s)."
            : " GET autenticado sem token não devolveu dado (401/403 ou vazio).";

        return new ProvaNavegadorDto(
            alvo.Id, alvo.Nome, urlBase, pagina.Url, pagina.Status,
            DateTime.Now, resumo, podePromover, headers, rotas);
    }

    private List<string> RotasGet(Models.Alvo aAlvo)
    {
        var rotas = aAlvo.Rotas
            .Where(r => r.Metodo.Equals("GET", StringComparison.OrdinalIgnoreCase)
                        && (r.TipoRota == "Autenticada" || r.PermiteAtaque))
            .Select(r => Normalizar(r.Caminho))
            .ToList();

        if (rotas.Count == 0)
        {
            rotas = ValidacaoService.CatalogoConector(aAlvo, aConectores)
                .Where(r => r.Metodo.Equals("GET", StringComparison.OrdinalIgnoreCase))
                .Select(r => Normalizar(r.Caminho))
                .ToList();
        }

        var ehGestao = (aAlvo.ConectorNav?.Codigo ?? "")
                           .Equals("GestaoDesconto", StringComparison.OrdinalIgnoreCase)
                       || aAlvo.Nome.Contains("desconto", StringComparison.OrdinalIgnoreCase);
        if (ehGestao && !rotas.Contains("/api/descontos", StringComparer.OrdinalIgnoreCase))
            rotas.Insert(0, "/api/descontos");
        if (!rotas.Contains("/health", StringComparer.OrdinalIgnoreCase))
            rotas.Add("/health");

        return rotas.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    private static async Task<(string Url, int Status, Dictionary<string, string> Todos)> TentarPaginaAsync(
        HttpClient aHttp, string aUrlBase, CancellationToken aCt)
    {
        foreach (var path in new[] { "/", "/login/", "/login" })
        {
            var url = aUrlBase + path;
            try
            {
                using var res = await aHttp.GetAsync(url, aCt);
                if ((int)res.StatusCode is >= 200 and < 400 || path == "/login/")
                    return (url, (int)res.StatusCode, ColetarHeaders(res));
            }
            catch when (!aCt.IsCancellationRequested)
            {
                /* tenta o próximo */
            }
        }

        return (aUrlBase + "/", 0, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));
    }

    private static Dictionary<string, string> ColetarHeaders(HttpResponseMessage aRes)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        void Add(string nome, IEnumerable<string> valores)
        {
            var v = string.Join(", ", valores);
            if (!map.ContainsKey(nome))
                map[nome] = v;
        }

        foreach (var h in aRes.Headers)
            Add(h.Key, h.Value);
        foreach (var h in aRes.Content.Headers)
            Add(h.Key, h.Value);
        return map;
    }

    private static List<HeaderProvaDto> AvaliarHeaders(Dictionary<string, string> aTodos, string aAlvoNome)
    {
        var lista = new List<HeaderProvaDto>();
        foreach (var (nome, esperado, impacto) in HeadersAlvo)
        {
            aTodos.TryGetValue(nome, out var valor);
            var presente = !string.IsNullOrWhiteSpace(valor);
            if (nome == "X-Content-Type-Options")
                presente = valor?.Contains("nosniff", StringComparison.OrdinalIgnoreCase) == true;
            if (nome == "X-Frame-Options")
            {
                var csp = aTodos.TryGetValue("Content-Security-Policy", out var c) ? c : null;
                presente = valor != null || (csp?.Contains("frame-ancestors", StringComparison.OrdinalIgnoreCase) == true);
            }
            var impactoAlvo = impacto.Replace("{alvo}", string.IsNullOrWhiteSpace(aAlvoNome) ? "esta aplicação" : aAlvoNome);
            lista.Add(new HeaderProvaDto(nome, valor, esperado, presente, impactoAlvo));
        }
        return lista;
    }

    private static async Task<RotaProvaDto> ProvarGetAsync(HttpClient aHttp, string aUrlBase, string aCaminho, CancellationToken aCt)
    {
        var url = aUrlBase + aCaminho;
        try
        {
            using var res = await aHttp.GetAsync(url, aCt);
            var status = (int)res.StatusCode;
            var corpo = await res.Content.ReadAsStringAsync(aCt);
            var ehHealth = aCaminho.Contains("health", StringComparison.OrdinalIgnoreCase);
            var ct = res.Content.Headers.ContentType?.MediaType ?? "";
            var evidencia = MontarEvidencia(corpo, ct);
            var leu = !ehHealth && status is >= 200 and < 300 && ContemDado(corpo);

            var detalhe = ehHealth
                ? (status is >= 200 and < 300 ? "Health público ok." : $"Health respondeu {status}.")
                : leu
                    ? $"Conseguiu ler sem JWT (HTTP {status}). O trecho está no card abaixo."
                    : status is 401 or 403
                        ? $"Protegido: HTTP {status} sem token."
                        : $"HTTP {status} sem corpo útil — não leu dado de negócio.";

            return new RotaProvaDto("GET", aCaminho, status, leu, detalhe, evidencia);
        }
        catch (Exception ex) when (!aCt.IsCancellationRequested)
        {
            return new RotaProvaDto("GET", aCaminho, 0, false, $"Não conectou: {ex.Message}", null);
        }
    }

    private static string? MontarEvidencia(string? aCorpo, string aContentType)
    {
        if (string.IsNullOrWhiteSpace(aCorpo)) return null;
        var t = aCorpo.Trim();
        var ehHtml = aContentType.Contains("html", StringComparison.OrdinalIgnoreCase)
                     || t.StartsWith("<!DOCTYPE", StringComparison.OrdinalIgnoreCase)
                     || t.StartsWith("<html", StringComparison.OrdinalIgnoreCase)
                     || (t.StartsWith('<') && t.Contains("<title", StringComparison.OrdinalIgnoreCase));
        if (ehHtml)
            return ResumoHtml(t);
        return Truncar(t, 4000);
    }

    private static string ResumoHtml(string aHtml)
    {
        var linhas = new List<string> { "Tipo: HTML da página (o que o browser abre sem login)." };
        var title = Regex.Match(aHtml, @"<title[^>]*>(.*?)</title>", RegexOptions.IgnoreCase | RegexOptions.Singleline);
        if (title.Success)
            linhas.Add("Título: " + LimparTexto(title.Groups[1].Value));
        var app = Regex.Match(aHtml, @"<meta[^>]+name=[""']application-name[""'][^>]+content=[""']([^""']+)[""']", RegexOptions.IgnoreCase);
        if (!app.Success)
            app = Regex.Match(aHtml, @"content=[""']([^""']+)[""'][^>]+name=[""']application-name[""']", RegexOptions.IgnoreCase);
        if (app.Success)
            linhas.Add("Aplicação: " + LimparTexto(app.Groups[1].Value));
        var desc = Regex.Match(aHtml, @"<meta[^>]+name=[""']description[""'][^>]+content=[""']([^""']+)[""']", RegexOptions.IgnoreCase);
        if (!desc.Success)
            desc = Regex.Match(aHtml, @"content=[""']([^""']+)[""'][^>]+name=[""']description[""']", RegexOptions.IgnoreCase);
        if (desc.Success)
            linhas.Add("Descrição: " + LimparTexto(desc.Groups[1].Value));
        var settings = Regex.Match(aHtml, @"__RAD_APP_SETTINGS__\s*=\s*(\{.*?\})", RegexOptions.Singleline);
        if (settings.Success)
            linhas.Add("Settings no HTML: " + settings.Groups[1].Value);
        var visivel = Regex.Replace(aHtml, @"<script[\s\S]*?</script>", " ", RegexOptions.IgnoreCase);
        visivel = Regex.Replace(visivel, @"<style[\s\S]*?</style>", " ", RegexOptions.IgnoreCase);
        visivel = Regex.Replace(visivel, "<[^>]+>", " ");
        visivel = LimparTexto(visivel);
        if (visivel.Length > 0)
            linhas.Add("Texto visível: " + Truncar(visivel, 500));
        return string.Join("\n", linhas);
    }

    private static string LimparTexto(string aTexto)
    {
        var t = Regex.Replace(aTexto, @"\s+", " ").Trim();
        return System.Net.WebUtility.HtmlDecode(t);
    }

    private static bool ContemDado(string? aCorpo)
    {
        if (string.IsNullOrWhiteSpace(aCorpo)) return false;
        var t = aCorpo.Trim();
        if (t.Length < 8) return false;
        if (t is "[]" or "{}") return false;
        return t[0] is '{' or '[' or '<';
    }

    private static string Normalizar(string aCaminho)
    {
        var path = aCaminho.StartsWith('/') ? aCaminho : "/" + aCaminho;
        return Regex.Replace(path, @"\{[^}]+\}", "1");
    }

    private static string? Truncar(string? aTexto, int aMax)
    {
        if (string.IsNullOrEmpty(aTexto)) return null;
        return aTexto.Length <= aMax ? aTexto : aTexto[..aMax] + "…";
    }
}
