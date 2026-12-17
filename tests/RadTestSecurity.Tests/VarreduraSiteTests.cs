using System.Net;
using System.Net.Sockets;
using System.Text;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Workers;

namespace RadTestSecurity.Tests;

/// <summary>
/// Sobe um "site React mal publicado" falso em localhost e roda a varredura do site de verdade.
/// O servidor devolve index.html com 200 para qualquer caminho, como um SPA.
/// </summary>
public sealed class VarreduraSiteTests : IDisposable
{
    private static readonly string SegredoFake = "Liv" + "eKey-9f8e7d6c5b4a";

    private readonly HttpListener _listener = new();
    private readonly string _base;
    private readonly Dictionary<string, (string Tipo, string Corpo)> _arquivos;
    private readonly CancellationTokenSource _cts = new();

    public VarreduraSiteTests()
    {
        var porta = PortaLivre();
        _base = $"http://localhost:{porta}/";

        _arquivos = new()
        {
            ["/.env"] = ("text/plain", "DB_HOST=sql01\nDB_PASS" + "WORD=" + SegredoFake + "\n"),
            ["/.git/HEAD"] = ("text/plain", "ref: refs/heads/main\n"),
            ["/assets/index-a1.js"] = ("application/javascript",
                "const e={MODE:\"production\",VITE_PAYMENT_API_" + "KEY:\"" + SegredoFake + "\"};\n//# sourceMappingURL=index-a1.js.map"),
            ["/assets/index-a1.js.map"] = ("application/json", "{\"version\":3,\"sources\":[\"../src/main.tsx\"]}"),
        };

        _listener.Prefixes.Add(_base);
        _listener.Start();
        _ = Task.Run(AtenderAsync);
    }

    [Fact]
    public async Task Acha_env_git_segredo_no_js_e_source_map_sem_falso_positivo()
    {
        var achados = new List<AchadoArquivo>();

        await ArquivosWorker.VarrerSiteAsync(_base, achados, CancellationToken.None);

        var regras = achados.Select(a => a.RegraCodigo).ToHashSet();
        Assert.Contains("SITE-ENV", regras);
        Assert.Contains("SITE-GIT", regras);
        Assert.Contains("COD-CODIGOSENHA", regras);   // VITE_..._KEY no bundle
        Assert.Contains("SITE-SOURCEMAP", regras);

        // O .env tem senha dentro → sobe para crítico; e só o /.env (os outros .env.* caem no index.html)
        var env = Assert.Single(achados, a => a.RegraCodigo == "SITE-ENV");
        Assert.Equal("Critical", env.Severidade);
        Assert.Contains("DB_HOST, DB_PASSWORD", env.Evidencia);

        // Nada de appsettings/web.config/backups: o SPA devolve index.html e isso não é exposição
        Assert.DoesNotContain(achados, a => a.RegraCodigo is "SITE-APPSETTINGS" or "SITE-WEBCONFIG" or "SITE-BACKUP" or "SITE-DUMP");

        // Regra de ouro: o segredo nunca sai inteiro
        Assert.All(achados, a => Assert.DoesNotContain(SegredoFake, a.Evidencia ?? ""));
    }

    private async Task AtenderAsync()
    {
        const string indexHtml =
            "<!doctype html><html><head><script type=\"module\" src=\"/assets/index-a1.js\"></script></head>" +
            "<body><div id=\"root\"></div></body></html>";

        while (!_cts.IsCancellationRequested)
        {
            HttpListenerContext ctx;
            try { ctx = await _listener.GetContextAsync(); }
            catch { return; }

            var caminho = ctx.Request.Url!.AbsolutePath;
            var (tipo, corpo) = _arquivos.TryGetValue(caminho, out var arq) ? arq : ("text/html", indexHtml);
            var bytes = Encoding.UTF8.GetBytes(corpo);
            ctx.Response.StatusCode = 200;
            ctx.Response.ContentType = tipo;
            await ctx.Response.OutputStream.WriteAsync(bytes);
            ctx.Response.Close();
        }
    }

    private static int PortaLivre()
    {
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var porta = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();
        return porta;
    }

    public void Dispose()
    {
        _cts.Cancel();
        _listener.Stop();
        _listener.Close();
    }
}
