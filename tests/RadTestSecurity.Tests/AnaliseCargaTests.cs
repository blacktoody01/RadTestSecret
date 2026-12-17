using RadTestSecurity.Api.Checks;
using Xunit;

namespace RadTestSecurity.Tests;

/// <summary>
/// Distribuição de status HTTP na Carga: distingue rate limit (429, rejeição controlada) e falta de
/// resposta (0, possível ruído do próprio teste) de um erro real do servidor (5xx).
/// </summary>
public class AnaliseCargaTests
{
    [Fact]
    public void Desserializa_json_valido()
    {
        var d = AnaliseCarga.Desserializar("""{"200":712,"429":280,"0":8}""");
        Assert.NotNull(d);
        Assert.Equal(712, d![200]);
        Assert.Equal(280, d[429]);
        Assert.Equal(8, d[0]);
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("não é json")]
    public void Desserializa_entrada_invalida_sem_lancar(string? aJson)
        => Assert.Null(AnaliseCarga.Desserializar(aJson));

    [Fact]
    public void Serializa_e_desserializa_ida_e_volta()
    {
        var original = new Dictionary<int, long> { [200] = 10, [429] = 5 };
        var json = AnaliseCarga.Serializar(original);
        var volta = AnaliseCarga.Desserializar(json);
        Assert.Equal(original, volta);
    }

    [Theory]
    [InlineData(0, "sem resposta (timeout/conexão recusada)")]
    [InlineData(200, "sucesso")]
    [InlineData(429, "rate limit (rejeição controlada)")]
    [InlineData(500, "erro do servidor")]
    [InlineData(403, "rejeição do cliente/alvo")]
    public void Classifica_codigo(int aCodigo, string aEsperado)
        => Assert.Equal(aEsperado, AnaliseCarga.Classificar(aCodigo));

    [Fact]
    public void Formata_distribuicao_ordenada_por_frequencia_com_percentual()
    {
        var json = AnaliseCarga.Serializar(new Dictionary<int, long> { [200] = 712, [429] = 280, [0] = 8 });
        var texto = AnaliseCarga.FormatarDistribuicao(json);

        Assert.Equal("200: 712 (71,2%) · 429: 280 (28,0%) · 0 sem resposta: 8 (0,8%)", texto);
    }

    [Fact]
    public void Formata_distribuicao_vazia_devolve_string_vazia()
    {
        Assert.Equal("", AnaliseCarga.FormatarDistribuicao(null));
        Assert.Equal("", AnaliseCarga.FormatarDistribuicao("{}"));
    }

    [Fact]
    public void Formata_distribuicao_limita_aos_mais_frequentes()
    {
        var json = AnaliseCarga.Serializar(new Dictionary<int, long>
        { [200] = 100, [429] = 50, [500] = 10, [502] = 5, [503] = 3, [404] = 1 });
        var texto = AnaliseCarga.FormatarDistribuicao(json, aMaxCodigos: 3);
        Assert.Equal(3, texto.Split(" · ").Length);
        Assert.StartsWith("200:", texto);
    }

    [Fact]
    public void Erro_predominante_rate_limit_e_sem_resposta_nao_e_falha_real()
    {
        // 97% dos não-sucesso são 429/0: predomina rejeição controlada, não 5xx.
        var json = AnaliseCarga.Serializar(new Dictionary<int, long> { [200] = 712, [429] = 270, [0] = 10, [500] = 8 });
        Assert.True(AnaliseCarga.ErroPredominanteESemRespostaOuRateLimit(json));
    }

    [Fact]
    public void Erro_predominante_5xx_e_falha_real()
    {
        // A maioria dos não-sucesso é 500: falha real do servidor sob carga.
        var json = AnaliseCarga.Serializar(new Dictionary<int, long> { [200] = 712, [500] = 250, [429] = 38 });
        Assert.False(AnaliseCarga.ErroPredominanteESemRespostaOuRateLimit(json));
    }

    [Fact]
    public void Sem_erros_nao_afirma_nada()
    {
        var json = AnaliseCarga.Serializar(new Dictionary<int, long> { [200] = 1000 });
        Assert.False(AnaliseCarga.ErroPredominanteESemRespostaOuRateLimit(json));
    }

    [Fact]
    public void Sem_dados_nao_afirma_nada()
        => Assert.False(AnaliseCarga.ErroPredominanteESemRespostaOuRateLimit(null));
}
