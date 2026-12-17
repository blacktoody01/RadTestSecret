using System.Net;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Tests;

public class LoginAlvoHardeningTests
{
    private sealed class FakeHandler : HttpMessageHandler
    {
        private readonly Func<string, int, HttpResponseMessage> _responder;
        public List<string> Corpos { get; } = new();
        public FakeHandler(Func<string, int, HttpResponseMessage> aResponder) => _responder = aResponder;

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var corpo = request.Content == null ? "" : await request.Content.ReadAsStringAsync(ct);
            Corpos.Add(corpo);
            return _responder(corpo, Corpos.Count);
        }
    }

    private static readonly Alvo Alvo = new() { Nome = "X", UrlBase = "https://painel.exemplo.com" };

    private static (SessaoAlvo? Sessao, FakeHandler Handler) Entrar(Func<string, int, HttpResponseMessage> aResponder)
    {
        var handler = new FakeHandler(aResponder);
        using var http = new HttpClient(handler);
        var sessao = LoginAlvo.EntrarAsync(http, Alvo, "kevin", "segredo", NullLogger.Instance).GetAwaiter().GetResult();
        return (sessao, handler);
    }

    [Fact]
    public void Tenta_username_password_primeiro_e_pega_o_cookie()
    {
        var (sessao, handler) = Entrar((corpo, _) =>
        {
            if (corpo.Contains("\"username\"") && corpo.Contains("\"password\""))
            {
                var r = new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent("{}", Encoding.UTF8, "application/json") };
                r.Headers.TryAddWithoutValidation("Set-Cookie", "sid=abc123; Path=/; HttpOnly");
                return r;
            }
            return new HttpResponseMessage(HttpStatusCode.BadRequest) { Content = new StringContent("{\"detail\":\"campos\"}") };
        });

        Assert.NotNull(sessao);
        Assert.Equal("Cookie", sessao!.Cabecalho);
        Assert.Contains("sid=abc123", sessao.Valor);
        Assert.Single(handler.Corpos); // acertou de primeira, sem queimar requisicoes
        Assert.Contains("\"username\"", handler.Corpos[0]);
    }

    [Fact]
    public void Espera_no_429_e_tenta_de_novo()
    {
        var (sessao, handler) = Entrar((_, n) =>
        {
            if (n == 1)
            {
                var r = new HttpResponseMessage((HttpStatusCode)429);
                r.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.Zero);
                return r;
            }
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent("{\"token\":\"abcdefghijklmnopqrstuvwxyz123456\"}", Encoding.UTF8, "application/json")
            };
        });

        Assert.NotNull(sessao);
        Assert.Equal("Authorization", sessao!.Cabecalho);
        Assert.StartsWith("Bearer ", sessao.Valor);
        Assert.Equal(2, handler.Corpos.Count); // 429 e a retentativa
    }

    [Fact]
    public void Para_no_primeiro_401_para_nao_bloquear_a_conta()
    {
        var (sessao, handler) = Entrar((_, _) =>
            new HttpResponseMessage(HttpStatusCode.Unauthorized) { Content = new StringContent("{\"detail\":\"invalidas\"}") });

        Assert.Null(sessao);
        Assert.Single(handler.Corpos); // 401 = credencial recusada; nao insiste em outros formatos
    }

    [Fact]
    public void Para_no_429_persistente()
    {
        var (sessao, handler) = Entrar((_, _) =>
        {
            var r = new HttpResponseMessage((HttpStatusCode)429);
            r.Headers.RetryAfter = new System.Net.Http.Headers.RetryConditionHeaderValue(TimeSpan.Zero);
            return r;
        });

        Assert.Null(sessao);
        Assert.Equal(2, handler.Corpos.Count); // 1 tentativa + 1 retentativa, depois desiste
    }
}
