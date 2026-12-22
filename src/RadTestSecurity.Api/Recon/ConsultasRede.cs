using System.Net;
using System.Text.Json;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Api.Recon;

/// <summary>HTTP de recon: respeita o proxy de saída e nunca estoura por timeout (só pelo cancelamento do teste).</summary>
public static class ConsultasRede
{
    private static HttpClient Criar(TimeSpan aTimeout)
    {
        var handler = new HttpClientHandler { AllowAutoRedirect = true, MaxAutomaticRedirections = 5 };
        ProxySaida.AplicarEm(handler);
        return new HttpClient(handler) { Timeout = aTimeout };
    }

    public static Task<(HttpStatusCode Status, string Corpo, Dictionary<string, string> Headers)> GetAsync(
        string aUrl, CancellationToken aCt, TimeSpan? aTimeout = null, string? aBearer = null) =>
        GetInternoAsync(aUrl, aTimeout ?? TimeSpan.FromSeconds(10), aBearer, aCt);

    private static async Task<(HttpStatusCode Status, string Corpo, Dictionary<string, string> Headers)> GetInternoAsync(
        string aUrl, TimeSpan aTimeout, string? aBearer, CancellationToken aCt)
    {
        using var http = Criar(aTimeout);
        var headers = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, aUrl);
            req.Headers.UserAgent.ParseAdd("RadTestSecurity/1.0 (recon)");
            if (aBearer != null) req.Headers.Authorization = new("Bearer", aBearer);
            using var resp = await http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, aCt);
            foreach (var h in resp.Headers) headers[h.Key] = string.Join(", ", h.Value);
            foreach (var h in resp.Content.Headers) headers[h.Key] = string.Join(", ", h.Value);
            var corpo = await resp.Content.ReadAsStringAsync(aCt);
            return (resp.StatusCode, corpo.Length > 200_000 ? corpo[..200_000] : corpo, headers);
        }
        catch when (!aCt.IsCancellationRequested)
        {
            return (HttpStatusCode.ServiceUnavailable, "", headers);
        }
    }

    /// <summary>DNS over HTTPS (Cloudflare). Devolve os "data" do tipo pedido.</summary>
    public static async Task<List<string>> DnsAsync(string aNome, string aTipo, CancellationToken aCt)
    {
        using var http = Criar(TimeSpan.FromSeconds(8));
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get,
                $"https://cloudflare-dns.com/dns-query?name={Uri.EscapeDataString(aNome)}&type={aTipo}");
            req.Headers.Accept.ParseAdd("application/dns-json");
            using var resp = await http.SendAsync(req, aCt);
            if (!resp.IsSuccessStatusCode) return [];
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync(aCt));
            if (!doc.RootElement.TryGetProperty("Answer", out var respostas)) return [];
            return respostas.EnumerateArray()
                .Select(a => a.TryGetProperty("data", out var d) ? d.GetString() ?? "" : "")
                .Where(s => s.Length > 0)
                .ToList();
        }
        catch when (!aCt.IsCancellationRequested)
        {
            return [];
        }
    }

    /// <summary>Certificate Transparency (crt.sh): nomes já emitidos para o domínio.</summary>
    public static async Task<List<string>> CertificateTransparencyAsync(string aDominio, CancellationToken aCt)
    {
        using var http = Criar(TimeSpan.FromSeconds(25));
        try
        {
            var url = $"https://crt.sh/?q={Uri.EscapeDataString("%." + aDominio)}&output=json";
            var texto = await http.GetStringAsync(url, aCt);
            using var doc = JsonDocument.Parse(texto);
            return doc.RootElement.EnumerateArray()
                .SelectMany(e => (e.TryGetProperty("name_value", out var n) ? n.GetString() ?? "" : "")
                    .Split('\n'))
                .Select(s => s.Trim().TrimStart('*', '.').ToLowerInvariant())
                .Where(s => s.EndsWith("." + aDominio, StringComparison.Ordinal) && !s.Contains(' '))
                .Distinct()
                .ToList();
        }
        catch when (!aCt.IsCancellationRequested)
        {
            return [];
        }
    }

    public static async Task<string?> IpAsync(string aHost, CancellationToken aCt)
    {
        try
        {
            var ips = await Dns.GetHostAddressesAsync(aHost, aCt);
            return ips.FirstOrDefault(i => i.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)?.ToString();
        }
        catch when (!aCt.IsCancellationRequested)
        {
            return null;
        }
    }
}
