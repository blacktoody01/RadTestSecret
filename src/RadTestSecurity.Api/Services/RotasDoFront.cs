using System.Text.Json;
using System.Text.RegularExpressions;

namespace RadTestSecurity.Api.Services;

/// <summary>Rota candidata lida do JavaScript do front.</summary>
/// <param name="Api">true = caminho explícito de API (/api/..., /v1/...); false = relativo, precisa de prefixo/confirmação.</param>
public record CandidatoRota(string Metodo, string Caminho, bool Api);

/// <summary>
/// Lê o JavaScript publicado do front (React/Vite, Next.js, CRA, Angular) atrás das chamadas que ele faz para a API.
/// Funções puras: a parte de rede fica no RotaDiscoveryService.
/// </summary>
public static partial class RotasDoFront
{
    // "…", '…' ou `…` que começam com / (ou com ${base}/)
    [GeneratedRegex(@"(?<q>[""'`])(?<v>(?:\$\{[^{}`""']{1,60}\})?/[A-Za-z0-9_\-./{}$?=&%:]{1,200}?)\k<q>")]
    private static partial Regex Literal();

    [GeneratedRegex(@"\$\{[^}]*\}")]
    private static partial Regex Interpolacao();

    [GeneratedRegex(@"^/(api|rest|graphql|odata)(/|$)|^/v\d+(/|$)", RegexOptions.IgnoreCase)]
    private static partial Regex CaminhoDeApi();

    [GeneratedRegex(@"\.(get|post|put|patch|delete|del)\s*(<[^>]{0,40}>)?\s*\(\s*$", RegexOptions.IgnoreCase)]
    private static partial Regex MetodoAntes();

    [GeneratedRegex(@"[""'](GET|POST|PUT|PATCH|DELETE)[""']\s*,\s*$", RegexOptions.IgnoreCase)]
    private static partial Regex MetodoArgumentoAntes();

    [GeneratedRegex(@"^[^;]{0,250}?method\s*:\s*[""'](GET|POST|PUT|PATCH|DELETE)[""']", RegexOptions.IgnoreCase)]
    private static partial Regex MetodoDepois();

    [GeneratedRegex(@"[""'`](/[A-Za-z0-9_-]+(?:/v\d+)?)\$\{|[""'](/[A-Za-z0-9_-]+(?:/v\d+)?)[""']\s*\+|baseURL\s*:\s*[""'`](/[A-Za-z0-9_/-]+)[""'`]")]
    private static partial Regex Prefixo();

    // baseURL: "https://api…" | "https://…/api" | VITE_API_URL / NEXT_PUBLIC_API_URL / REACT_APP_API_URL = "https://…"
    [GeneratedRegex(@"baseURL\s*:\s*[""'`](https?://[^""'`\s]+)[""'`]|[""'](https?://[^""'\s]+/api)/?[""']|(?:VITE|NEXT_PUBLIC|REACT_APP)_API[A-Z_]*[""']?\s*[:=]\s*[""'`](https?://[^""'`\s]+)[""'`]", RegexOptions.IgnoreCase)]
    private static partial Regex ApiAbsoluta();

    [GeneratedRegex(@"<script[^>]+src\s*=\s*[""']([^""']+)[""']|<link[^>]+href\s*=\s*[""']([^""']+\.js(?:\?[^""']*)?)[""']", RegexOptions.IgnoreCase)]
    private static partial Regex ScriptNoHtml();

    // Build: chunks .js (Vite /assets, Next static/chunks, CRA static/js).
    // Vite em modo dev: serve o fonte transformado (/src/App.tsx?t=…), e os imports apontam para /src/….tsx|ts|jsx|vue.
    [GeneratedRegex(@"[""'`]((?:/_next/)?static/chunks/[A-Za-z0-9_\-./\[\]%]+\.js|(?:\.{1,2}/|/assets/|assets/|/static/js/|static/js/)[A-Za-z0-9_\-./]+\.js|/src/[A-Za-z0-9_\-./@]+\.(?:m?[jt]sx?|vue|svelte))(?:\?[A-Za-z0-9=&._-]*)?[""'`]")]
    private static partial Regex ScriptNoJs();

    private static readonly string[] _prefixosEstaticos =
        ["/_next", "/static", "/assets", "/fonts", "/font", "/images", "/image", "/img", "/icons", "/avatars",
         "/favicon", "/media", "/css", "/js", "/locales", "/i18n", "/node_modules", "/@", "/src/"];

    private static readonly string[] _palavrasArriscadas =
        ["gerar", "sincroniz", "enviar", "excluir", "remover", "delete", "logout", "sair", "reset", "testar",
         "importar", "processar", "executar", "aprovar", "cancelar", "pagar", "send", "sync", "run", "purge",
         "limpar", "dispatch", "redeem", "disparar", "notificar", "restaurar", "backup"];

    /// <summary>Scripts do mesmo host citados no HTML (script src, preload e chunks do Next no payload RSC).</summary>
    public static IEnumerable<Uri> ScriptsDoHtml(string aHtml, Uri aPagina)
    {
        foreach (Match m in ScriptNoHtml().Matches(aHtml))
            if (Resolver(m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Value, aPagina) is { } u) yield return u;
        foreach (var u in ScriptsDoJs(aHtml, aPagina)) yield return u;
    }

    /// <summary>Chunks citados dentro de um JS (import dinâmico do Vite, static/chunks do Next, static/js do CRA).</summary>
    public static IEnumerable<Uri> ScriptsDoJs(string aJs, Uri aArquivo)
    {
        foreach (Match m in ScriptNoJs().Matches(aJs))
        {
            var v = m.Groups[1].Value;
            if (v.StartsWith("static/chunks/")) v = "/_next/" + v;
            if (Resolver(v, aArquivo) is { } u) yield return u;
        }
    }

    private static Uri? Resolver(string aRef, Uri aBase)
    {
        var r = System.Net.WebUtility.HtmlDecode(aRef.Trim());
        if (r.Length == 0 || r.StartsWith("data:")) return null;
        if (!Uri.TryCreate(aBase, r, out var u)) return null;
        return u.Scheme is "http" or "https" && u.Authority.Equals(aBase.Authority, StringComparison.OrdinalIgnoreCase) ? u : null;
    }

    /// <summary>Prefixos que o cliente HTTP do front cola na frente dos caminhos (ex.: fetch(`/api${p}`) → "/api").</summary>
    public static List<string> Prefixos(string aJs) =>
        Prefixo().Matches(aJs)
            .Select(m => (m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value).TrimEnd('/'))
            .Where(p => p.Length > 1 && !EhEstatico(p))
            .ToList();

    /// <summary>URL absoluta de API em outro host (ex.: baseURL: "https://api.empresa.com").</summary>
    public static List<string> ApisAbsolutas(string aJs) =>
        ApiAbsoluta().Matches(aJs)
            .Select(m => m.Groups[1].Success ? m.Groups[1].Value : m.Groups[2].Success ? m.Groups[2].Value : m.Groups[3].Value)
            .Where(u => !u.Contains("${"))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

    public static List<CandidatoRota> Extrair(string aJs)
    {
        var lista = new List<CandidatoRota>();
        foreach (Match m in Literal().Matches(aJs))
        {
            var caminho = Normalizar(m.Groups["v"].Value);
            if (caminho == null) continue;

            var antes = aJs.AsSpan(Math.Max(0, m.Index - 60), Math.Min(60, m.Index)).ToString();
            var depoisIni = m.Index + m.Length;
            var depois = aJs.Substring(depoisIni, Math.Min(260, aJs.Length - depoisIni));
            var metodo = "GET";
            if (MetodoAntes().Match(antes) is { Success: true } ma)
                metodo = ma.Groups[1].Value.ToUpperInvariant() == "DEL" ? "DELETE" : ma.Groups[1].Value.ToUpperInvariant();
            else if (MetodoArgumentoAntes().Match(antes) is { Success: true } mb)
                metodo = mb.Groups[1].Value.ToUpperInvariant();
            else if (MetodoDepois().Match(depois) is { Success: true } mc)
                metodo = mc.Groups[1].Value.ToUpperInvariant();

            lista.Add(new CandidatoRota(metodo, caminho, CaminhoDeApi().IsMatch(caminho)));
        }
        return lista.Distinct().ToList();
    }

    /// <summary>Limpa o literal: tira base interpolada e querystring, troca ${x} por {id}. null = não é rota.</summary>
    public static string? Normalizar(string aBruto)
    {
        var v = aBruto;
        if (v.StartsWith("${"))
        {
            var fim = v.IndexOf('}');
            if (fim < 0) return null;
            v = v[(fim + 1)..];
        }
        v = v.Split('?', '#')[0];
        v = Interpolacao().Replace(v, "{id}");
        if (v.Contains('$') || v.Contains("//") || v.Contains("..") || v.Contains(':') || v.Contains('%')) return null;
        if (v.Contains('{') && !Regex.IsMatch(v.Replace("{id}", ""), @"^[^{}]*$")) return null;
        v = v.TrimEnd('/');
        if (v.Length < 2 || v.Length > 150) return null;
        if (Regex.IsMatch(v, @"\.(?:[A-Za-z0-9]{1,5}|webmanifest)$")) return null;   // arquivo (.js, .png, .json, .webmanifest…)
        if (EhEstatico(v)) return null;
        var segs = v.Split('/', StringSplitOptions.RemoveEmptyEntries);
        if (segs.Length == 0 || segs.All(s => s == "{id}")) return null;
        if (segs.Any(s => s.Contains('{') && s != "{id}")) return null;               // "api{id}": base colada sem barra
        if (segs.All(s => s.Length == 1)) return null;                             // "/a/b": lixo de minificação
        if (segs.Any(s => s is "node_modules" or "ROOT" or "webpack" or "turbopack" or "__next")) return null;
        if (!Regex.IsMatch(segs[0], "^[A-Za-z]")) return null;                 // "/1", "/{id}/x"
        if (segs.Any(s => s.Length > 60)) return null;
        return "/" + string.Join('/', segs);
    }

    private static bool EhEstatico(string aCaminho) =>
        _prefixosEstaticos.Any(p => aCaminho.Equals(p, StringComparison.OrdinalIgnoreCase)
                                    || aCaminho.StartsWith(p + "/", StringComparison.OrdinalIgnoreCase)
                                    || (p.EndsWith('/') && aCaminho.StartsWith(p, StringComparison.OrdinalIgnoreCase)));

    /// <summary>Nome sugere ação com efeito: não confirmamos com GET.</summary>
    public static bool EhArriscado(string aCaminho) =>
        _palavrasArriscadas.Any(p => aCaminho.Contains(p, StringComparison.OrdinalIgnoreCase));

    // Segmento que é um id (número, GUID ou hash) e vira {id} para a rota não duplicar por registro
    private static readonly Regex _idSegmento = new(
        @"^(?:\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,36}|[0-9a-fA-F]{24,})$", RegexOptions.Compiled);

    /// <summary>
    /// Extrai rotas de um arquivo HAR (tráfego que o navegador capturou, já logado).
    /// Fica só com o mesmo host do alvo (quando informado), tira querystring e estáticos, troca ids por {id} e remove repetidos.
    /// </summary>
    public static List<CandidatoRota> DeHar(string aHar, string? aHost = null)
    {
        var rotas = new List<CandidatoRota>();
        var vistos = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        JsonDocument doc;
        try { doc = JsonDocument.Parse(aHar); }
        catch (JsonException) { return rotas; }

        using (doc)
        {
            if (doc.RootElement.ValueKind != JsonValueKind.Object
                || !doc.RootElement.TryGetProperty("log", out var log)
                || !log.TryGetProperty("entries", out var entries)
                || entries.ValueKind != JsonValueKind.Array)
                return rotas;

            foreach (var e in entries.EnumerateArray())
            {
                if (e.ValueKind != JsonValueKind.Object || !e.TryGetProperty("request", out var req)) continue;
                var metodo = (req.TryGetProperty("method", out var m) ? m.GetString() : null)?.Trim().ToUpperInvariant();
                var url = req.TryGetProperty("url", out var u) ? u.GetString() : null;
                if (string.IsNullOrWhiteSpace(metodo) || string.IsNullOrWhiteSpace(url)) continue;
                if (metodo is "OPTIONS" or "HEAD" or "CONNECT" or "TRACE") continue;
                if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) || !uri.Scheme.StartsWith("http", StringComparison.OrdinalIgnoreCase)) continue;
                if (!string.IsNullOrWhiteSpace(aHost) && !uri.Host.Equals(aHost, StringComparison.OrdinalIgnoreCase)) continue;

                var caminho = NormalizarHar(uri.AbsolutePath);
                if (caminho == null) continue;
                if (!vistos.Add(metodo + " " + caminho)) continue;
                rotas.Add(new CandidatoRota(metodo!, caminho, CaminhoDeApi().IsMatch(caminho)));
            }
        }
        return rotas;
    }

    /// <summary>Normaliza um caminho real (do HAR): tira query/fragmento, descarta estático/arquivo e troca ids por {id}.</summary>
    private static string? NormalizarHar(string aPath)
    {
        var v = (aPath ?? "").Split('?', '#')[0].Trim();
        if (v.Length == 0 || v == "/") return "/";
        if (!v.StartsWith('/')) v = "/" + v;
        v = v.TrimEnd('/');
        if (v.Length == 0) return "/";
        if (v.Length > 200) return null;
        if (Regex.IsMatch(v, @"\.(?:[A-Za-z0-9]{1,5}|webmanifest)$")) return null;  // .js, .css, .png, .json…
        if (EhEstatico(v)) return null;

        var segs = v.Split('/', StringSplitOptions.RemoveEmptyEntries)
            .Select(s => _idSegmento.IsMatch(s) ? "{id}" : s)
            .ToArray();
        return segs.Length == 0 ? "/" : "/" + string.Join('/', segs);
    }
}
