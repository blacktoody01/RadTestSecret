using RadTestSecurity.Api.Validacao;

namespace RadTestSecurity.Tests;

public class LeituraExpostaCompletaTests
{
    [Fact]
    public void Em_teste_mostra_o_dado_real_e_todos_os_registros()
    {
        var corpo = """[{"id":1,"email":"ana@x.com.br","senha":"abc123","cidade":"São Paulo"},{"id":2,"email":"b@x.com","senha":"x","cidade":"Rio"},{"id":3,"email":"c@x.com","senha":"y","cidade":"BH"},{"id":4,"email":"d@x.com","senha":"z","cidade":"Natal"}]""";
        var l = LeituraExposta.Analisar(corpo, "application/json", aCompleto: true);
        var ev = LeituraExposta.MontarEvidencia("GET", "http://h/api/u", 200, "application/json", l);

        Assert.Contains("ana@x.com.br", ev);
        Assert.Contains("abc123", ev);
        Assert.Contains("Natal", ev);                 // o 4º registro também vem
        Assert.Contains("São Paulo", ev);             // acento legível, não ã
        Assert.Contains("resposta real, completa", ev);
        Assert.Contains("[SEGREDO]", ev);             // continua apontando o que é sensível
        Assert.Equal("abc123", LeituraExposta.Texto("abc123", true));
    }

    [Fact]
    public void Fora_de_teste_continua_mascarado()
    {
        var l = LeituraExposta.Analisar("""{"senha":"abc123456","email":"ana@x.com.br"}""", "application/json");
        var ev = LeituraExposta.MontarEvidencia("GET", "http://h/api/u", 200, "application/json", l);
        Assert.DoesNotContain("abc123456", ev);
        Assert.DoesNotContain("ana@x.com.br", ev);
        Assert.DoesNotContain("abc123456", LeituraExposta.Texto("senha=abc123456", false));
    }
}
