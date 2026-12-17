using RadTestSecurity.Api.Checks;

namespace RadTestSecurity.Tests;

public class MiddlewareBypassCheckTests
{
    private static readonly MiddlewareBypassCheck Check = new();

    // Sonda falsa: decide a resposta por caminho e pela presenca do cabecalho de bypass.
    private static MiddlewareBypassCheck.Sonda Sonda(Func<string, bool, MiddlewareBypassCheck.Resposta> aRegra)
        => (caminho, bypass, _) => Task.FromResult(aRegra(caminho.Length == 0 ? "/" : caminho, bypass != null));

    private static MiddlewareBypassCheck.Resposta Red(string login) => new(307, login, EhNext: true);
    private static readonly MiddlewareBypassCheck.Resposta Ok   = new(200, null, EhNext: true);
    private static readonly MiddlewareBypassCheck.Resposta Nega = new(401, null, EhNext: true);

    private static ResultadoCheck Rodar(Func<string, bool, MiddlewareBypassCheck.Resposta> aRegra)
        => Check.AvaliarAsync(Sonda(aRegra)).GetAwaiter().GetResult();

    [Fact]
    public void Vulneravel_quando_o_cabecalho_abre_a_area_logada()
    {
        var r = Rodar((caminho, bypass) => caminho switch
        {
            "/"      => Red("/login?redirect=/admin"),
            "/admin" => bypass ? Ok : Red("/login?redirect=/admin"), // bypass contorna
            _        => new(404, null, true),
        });

        Assert.Equal(StatusControle.Falhou, r.Status);
        Assert.Contains("contornado", r.Detalhe);
        Assert.Contains("x-middleware-subrequest", r.Evidencia);
    }

    [Fact]
    public void Seguro_quando_a_raiz_continua_bloqueada_com_o_cabecalho()
    {
        // A propria raiz redireciona para login e ignora o bypass
        var r = Rodar((_, _) => Red("/login"));
        Assert.Equal(StatusControle.Passou, r.Status);
        Assert.Contains("segurou", r.Detalhe);
    }

    [Fact]
    public void Seguro_com_rota_que_devolve_401_mesmo_com_bypass()
    {
        var r = Rodar((caminho, _) => caminho switch
        {
            "/"      => Ok,     // landing publica
            "/admin" => Nega,   // 401 com e sem bypass
            _        => new(404, null, true),
        });
        Assert.Equal(StatusControle.Passou, r.Status);
    }

    [Fact]
    public void Pulado_quando_nao_e_Next()
    {
        var r = Rodar((_, _) => new(200, null, EhNext: false));
        Assert.Equal(StatusControle.Pulado, r.Status);
        Assert.Contains("parece ser Next", r.Detalhe);
    }

    [Fact]
    public void Pulado_quando_e_Next_mas_nao_ha_rota_protegida()
    {
        var r = Rodar((_, _) => Ok); // tudo 200, nada bloqueado
        Assert.Equal(StatusControle.Pulado, r.Status);
        Assert.Contains("achei uma rota protegida", r.Detalhe);
    }

    [Theory]
    [InlineData(401, null, true)]
    [InlineData(403, null, true)]
    [InlineData(307, "/login", true)]
    [InlineData(302, "/entrar", true)]
    [InlineData(307, "/auth/signin", true)]
    [InlineData(200, null, false)]
    [InlineData(307, "/home", false)]   // redirect que nao leva ao login nao e "bloqueado"
    public void EhBloqueado_classifica_a_resposta(int status, string? location, bool esperado)
        => Assert.Equal(esperado, MiddlewareBypassCheck.EhBloqueado(status, location));

    [Fact]
    public void Registro_inclui_o_CFG_04()
    {
        Assert.Contains(CheckRuleRegistry.ObterTodos(), c => c.Codigo == "CFG-04");
        Assert.Single(CheckRuleRegistry.ObterPorCodigos(["CFG-04"]));
    }
}
