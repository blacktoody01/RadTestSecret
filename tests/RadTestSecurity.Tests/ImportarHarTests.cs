using RadTestSecurity.Api.Services;

namespace RadTestSecurity.Tests;

public class ImportarHarTests
{
    private const string Har = """
    { "log": { "entries": [
      { "request": { "method": "GET",     "url": "https://app.test/api/usuarios" } },
      { "request": { "method": "GET",     "url": "https://app.test/api/usuarios/42" } },
      { "request": { "method": "GET",     "url": "https://app.test/api/usuarios/9c858901-8a57-4791-81fe-4c455b099bc9" } },
      { "request": { "method": "POST",    "url": "https://app.test/api/usuarios" } },
      { "request": { "method": "OPTIONS", "url": "https://app.test/api/usuarios" } },
      { "request": { "method": "GET",     "url": "https://app.test/_next/static/chunks/x.js" } },
      { "request": { "method": "GET",     "url": "https://app.test/logo.png" } },
      { "request": { "method": "GET",     "url": "https://outra.test/api/segredo" } },
      { "request": { "method": "GET",     "url": "https://app.test/admin/clientes?page=2" } },
      { "request": { "method": "GET",     "url": "https://app.test/api/usuarios" } }
    ]}}
    """;

    private static bool Tem(List<CandidatoRota> r, string metodo, string caminho) =>
        r.Any(x => x.Metodo == metodo && x.Caminho == caminho);

    [Fact]
    public void Pega_rotas_de_api_e_paginas_do_mesmo_host()
    {
        var r = RotasDoFront.DeHar(Har, "app.test");

        Assert.True(Tem(r, "GET", "/api/usuarios"));
        Assert.True(Tem(r, "POST", "/api/usuarios"));
        Assert.True(Tem(r, "GET", "/admin/clientes"));           // query tirada
        Assert.Contains(r, x => x.Caminho == "/api/usuarios" && x.Api);   // classificada como API
        Assert.Contains(r, x => x.Caminho == "/admin/clientes" && !x.Api); // pagina, nao API
    }

    [Fact]
    public void Troca_id_numerico_e_guid_por_template_e_junta()
    {
        var r = RotasDoFront.DeHar(Har, "app.test");
        Assert.True(Tem(r, "GET", "/api/usuarios/{id}"));
        Assert.False(Tem(r, "GET", "/api/usuarios/42"));
        // 42 e o GUID viram a mesma rota {id}
        Assert.Single(r.Where(x => x.Caminho == "/api/usuarios/{id}"));
    }

    [Fact]
    public void Descarta_estaticos_options_e_outro_host()
    {
        var r = RotasDoFront.DeHar(Har, "app.test");
        Assert.DoesNotContain(r, x => x.Caminho.Contains("_next") || x.Caminho.Contains("logo"));
        Assert.DoesNotContain(r, x => x.Caminho == "/api/segredo");   // outro host
        Assert.Equal(1, r.Count(x => x.Metodo == "GET" && x.Caminho == "/api/usuarios")); // OPTIONS fora, dedup ok
    }

    [Fact]
    public void Sem_host_pega_todos_os_hosts()
    {
        var r = RotasDoFront.DeHar(Har, null);
        Assert.True(Tem(r, "GET", "/api/segredo"));
    }

    [Theory]
    [InlineData("isso nao e json")]
    [InlineData("{}")]
    [InlineData("{\"log\":{}}")]
    [InlineData("[]")]
    public void Har_invalido_ou_vazio_retorna_lista_vazia(string conteudo)
        => Assert.Empty(RotasDoFront.DeHar(conteudo, "app.test"));
}
