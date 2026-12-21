using System.Net;
using System.Net.Sockets;
using RadTestSecurity.Api.Models;
using RadTestSecurity.Api.Services;
using Xunit;

namespace RadTestSecurity.Tests;

public class LiveOpsTests
{
    private static JobVivo Job(long aId = 1) =>
        new(aId, TipoJob.Check, 7, "API Homolog", "api.homolog.local", "Homolog", "CheckJobWorker", DateTime.UtcNow);

    [Fact]
    public void JobIniciado_publica_comando_com_alvo_e_job()
    {
        var bus = new LiveOpsBus();
        bus.JobIniciado(Job(42));

        var evs = bus.Desde(0);
        Assert.Equal("cmd", evs[0].Nivel);
        Assert.Equal("rad check --alvo api.homolog.local --job 42", evs[0].Texto);
        Assert.All(evs, e => Assert.Equal(42, e.JobId));
        Assert.Single(bus.Ativos);

        bus.JobFinalizado(Job(42), "Concluido");
        Assert.Empty(bus.Ativos);
        Assert.Equal("ok", bus.Desde(0)[^1].Nivel);
    }

    [Fact]
    public void Desde_devolve_so_o_que_e_novo()
    {
        var bus = new LiveOpsBus();
        for (var i = 0; i < 5; i++) bus.Publicar("info", $"linha {i}");
        var novas = bus.Desde(3);
        Assert.Equal([4L, 5L], novas.Select(e => e.Seq));
    }

    [Fact]
    public void Anel_nao_cresce_alem_da_capacidade()
    {
        var bus = new LiveOpsBus();
        for (var i = 0; i < LiveOpsBus.Capacidade + 50; i++) bus.Publicar("info", "x");
        var evs = bus.Desde(0, int.MaxValue);
        Assert.Equal(LiveOpsBus.Capacidade, evs.Count);
        Assert.Equal(bus.UltimoSeq, evs[^1].Seq);
    }

    [Fact]
    public void Publicar_mascara_segredos()
    {
        var bus = new LiveOpsBus();
        var ev = bus.Publicar("info", "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop");
        Assert.DoesNotContain("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghijklmnop", ev.Texto);
    }

    [Fact]
    public void Http_conta_trafego_e_limita_linhas_por_job()
    {
        var agora = new DateTime(2026, 12, 21, 12, 0, 0, DateTimeKind.Utc);
        var bus = new LiveOpsBus { Relogio = () => agora };
        LiveOpsContexto.Atual = Job();
        try
        {
            for (var i = 0; i < 40; i++) bus.Http("GET", new Uri("https://api.homolog.local/x?id=" + i), i < 30 ? 200 : 500, 12);
        }
        finally { LiveOpsContexto.Atual = null; }

        var ultimo = bus.Trafego()[^1];
        Assert.Equal(30, ultimo.Ok);
        Assert.Equal(10, ultimo.Erro);
        Assert.True(bus.Desde(0).Count(e => e.Texto.StartsWith("GET ")) <= 15);
        Assert.Equal(("api.homolog.local", 40), bus.TopHosts()[0]);
    }

    [Fact]
    public void Requisicao_ao_ZAP_mostra_o_que_o_ZAP_dispara_no_alvo()
    {
        var uri = new Uri("http://localhost:8090/JSON/core/action/sendRequest/?request=GET%20http%3A%2F%2F192.168.1.123%3A3100%2Fapi%2Fx%20HTTP%2F1.1%0D%0AHost%3A%20192.168.1.123&followRedirects=false");
        Assert.Equal("[zap] GET http://192.168.1.123:3100/api/x", LiveOpsBus.DescreverRequisicao("GET", uri, "192.168.1.123"));
        Assert.Equal("[zap] core view alerts", LiveOpsBus.DescreverRequisicao("GET", new Uri("http://localhost:8090/JSON/core/view/alerts/?baseurl=x"), "a"));
    }

    [Fact]
    public void Requisicao_a_outro_host_mostra_o_host()
    {
        Assert.Equal("GET /api", LiveOpsBus.DescreverRequisicao("GET", new Uri("https://alvo.local/api"), "alvo.local"));
        Assert.Equal("GET cdn.local:8443/a.js", LiveOpsBus.DescreverRequisicao("GET", new Uri("https://cdn.local:8443/a.js"), "alvo.local"));
    }

    [Fact]
    public void Http_fora_de_job_conta_mas_nao_vira_linha()
    {
        var bus = new LiveOpsBus();
        bus.Http("GET", new Uri("https://a.local/"), 200, 5);
        Assert.Empty(bus.Desde(0));
        Assert.Equal(1, bus.Trafego()[^1].Ok);
    }

    [Fact]
    public async Task Observer_captura_requisicao_real_do_HttpClient()
    {
        var bus = new LiveOpsBus();
        using var obs = new LiveOpsHttpObserver(bus);
        obs.Iniciar();

        // Porta livre e fechada: a requisição falha na conexão e mesmo assim tem de aparecer.
        var l = new TcpListener(IPAddress.Loopback, 0);
        l.Start();
        var porta = ((IPEndPoint)l.LocalEndpoint).Port;
        l.Stop();

        LiveOpsContexto.Atual = Job(9);
        try
        {
            using var http = new HttpClient();
            await Assert.ThrowsAnyAsync<HttpRequestException>(() => http.GetAsync($"http://127.0.0.1:{porta}/sonda"));
        }
        finally { LiveOpsContexto.Atual = null; }

        var ev = Assert.Single(bus.Desde(0), e => e.Texto.Contains("/sonda"));
        Assert.Equal("erro", ev.Nivel);
        Assert.Equal(9, ev.JobId);
    }
}
