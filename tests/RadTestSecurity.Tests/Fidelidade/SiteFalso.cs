using System.Net;
using System.Net.Sockets;
using System.Text;

namespace RadTestSecurity.Tests.Fidelidade;

/// <summary>Servidor HTTP em localhost para os testes de fidelidade. Responde pelo delegate.</summary>
public sealed class SiteFalso : IDisposable
{
    private readonly HttpListener _listener = new();
    private readonly CancellationTokenSource _cts = new();
    private readonly Func<HttpListenerRequest, (int Status, string Tipo, byte[] Corpo)> _responder;
    private int _requisicoes;

    public string Base { get; }
    public int Requisicoes => Volatile.Read(ref _requisicoes);
    public List<string> Caminhos { get; } = [];

    private readonly Func<HttpListenerRequest, IReadOnlyDictionary<string, string>>? _headers;

    public SiteFalso(Func<HttpListenerRequest, (int Status, string Tipo, byte[] Corpo)> aResponder,
        Func<HttpListenerRequest, IReadOnlyDictionary<string, string>>? aHeaders = null)
    {
        _responder = aResponder;
        _headers = aHeaders;
        Base = $"http://localhost:{PortaLivre()}/";
        _listener.Prefixes.Add(Base);
        _listener.Start();
        _ = Task.Run(AtenderAsync);
    }

    public static (int, string, byte[]) Texto(int aStatus, string aTipo, string aCorpo) =>
        (aStatus, aTipo, Encoding.UTF8.GetBytes(aCorpo));

    /// <summary>SPA: o mesmo index.html (com nonce e data que mudam) para qualquer caminho.</summary>
    public static SiteFalso Spa() => new(_ => Texto(200, "text/html", IndexHtml()));

    public static string IndexHtml() =>
        $"<!doctype html><html><head><meta name=\"nonce\" content=\"{Guid.NewGuid()}\">" +
        $"<meta name=\"gerado\" content=\"{DateTime.UtcNow:O}\"></head><body><div id=\"root\"></div></body></html>";

    private async Task AtenderAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            HttpListenerContext ctx;
            try { ctx = await _listener.GetContextAsync(); }
            catch { return; }

            Interlocked.Increment(ref _requisicoes);
            lock (Caminhos) Caminhos.Add(ctx.Request.Url!.AbsolutePath);
            try
            {
                var (status, tipo, corpo) = _responder(ctx.Request);
                ctx.Response.StatusCode = status;
                ctx.Response.ContentType = tipo;
                if (_headers != null)
                    foreach (var (nome, valor) in _headers(ctx.Request)) ctx.Response.Headers[nome] = valor;
                await ctx.Response.OutputStream.WriteAsync(corpo);
            }
            catch { ctx.Response.StatusCode = 500; }
            finally { ctx.Response.Close(); }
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
