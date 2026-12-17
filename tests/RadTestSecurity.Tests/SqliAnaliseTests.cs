using RadTestSecurity.Api.Sqli;

namespace RadTestSecurity.Tests;

public class SqliAnaliseTests
{
    private const string Lista = """[{"id":1,"nome":"Ana"},{"id":2,"nome":"Bruno"},{"id":3,"nome":"Carla"}]""";
    private const string Vazio = "[]";

    private static RespostaHttp R(int aStatus, string aCorpo, int aMs = 50) => new(aStatus, aCorpo, aMs);

    // ─── Falsos positivos antigos que não podem mais acontecer ──────────

    [Fact]
    public void Rota_que_ignora_o_parametro_nao_e_vulneravel()
    {
        // A API devolve a mesma lista para verdadeiro e falso: não está avaliando o texto
        Assert.False(SqliAnalise.DiferencaBooleana(R(200, Lista), R(200, Lista), R(200, Lista), "' OR 1=1--", "' OR 1=2--"));
    }

    [Fact]
    public void Eco_do_payload_na_validacao_nao_conta_como_erro_sql()
    {
        var corpo = """{"errors":{"id":["The value '' UNION SELECT NULL--' is not valid."]},"traceId":"00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00"}""";
        Assert.Null(SqliAnalise.ErroSqlNovo(corpo, """{"id":1}""", "' UNION SELECT NULL--"));
    }

    [Fact]
    public void Eco_com_escape_json_tambem_e_descontado()
    {
        var corpo = """{"erro":"valor inválido: '; SELECT * FROM tabela_inexistente--"}""";
        Assert.Null(SqliAnalise.ErroSqlNovo(corpo, "{}", "'; SELECT * FROM tabela_inexistente--"));
    }

    [Fact]
    public void Numero_de_versao_qualquer_nao_e_versao_do_sgbd()
    {
        Assert.Null(SqliAnalise.VersaoSgbdNova("""{"versao":"1.4.2","ip":"10.0.0.1"}""", "{}", "' UNION SELECT 1,@@version,3--"));
    }

    [Fact]
    public void Erro_que_ja_existe_na_referencia_nao_e_atribuido_ao_payload()
    {
        var erro = "Incorrect syntax near 'x'";
        Assert.Null(SqliAnalise.ErroSqlNovo(erro, erro, "'"));
    }

    [Fact]
    public void Rota_lenta_por_natureza_nao_vira_time_based()
    {
        // Referência já leva 3,5 s; payload levou 4 s
        Assert.False(SqliAnalise.AtrasoConfirmado(3500, 4000, 4100));
    }

    [Fact]
    public void Um_atraso_isolado_nao_confirma()
    {
        Assert.False(SqliAnalise.AtrasoConfirmado(80, 3200, 90));
    }

    // ─── Verdadeiros positivos ─────────────────────────────────────────

    [Fact]
    public void Booleano_verdadeiro_diferente_do_falso_e_vulneravel()
    {
        Assert.True(SqliAnalise.DiferencaBooleana(R(200, Lista), R(200, Lista), R(200, Vazio), "' OR 1=1--", "' OR 1=2--"));
    }

    [Fact]
    public void Booleano_instavel_nao_conclui()
    {
        Assert.False(SqliAnalise.DiferencaBooleana(R(200, Lista), R(200, Vazio), R(200, Vazio), "' OR 1=1--", "' OR 1=2--"));
    }

    [Fact]
    public void Booleano_bloqueado_nao_conclui()
    {
        Assert.False(SqliAnalise.DiferencaBooleana(R(403, "x"), R(403, "x"), R(200, Lista), "' OR 1=1--", "' OR 1=2--"));
    }

    [Fact]
    public void Erro_do_sql_server_so_com_payload_e_detectado()
    {
        var corpo = "Microsoft.Data.SqlClient.SqlException: Unclosed quotation mark after the character string ''.";
        Assert.Equal("unclosed quotation mark", SqliAnalise.ErroSqlNovo(corpo, """{"id":1}""", "'"));
    }

    [Fact]
    public void Versao_do_sql_server_vinda_do_union_e_detectada()
    {
        var corpo = """[{"a":1,"b":"Microsoft SQL Server 2022 (RTM) - 16.0.1000.6","c":3}]""";
        Assert.NotNull(SqliAnalise.VersaoSgbdNova(corpo, Lista, "' UNION SELECT 1,@@version,3--"));
    }

    [Fact]
    public void Atraso_repetido_acima_da_referencia_confirma()
    {
        Assert.True(SqliAnalise.AtrasoConfirmado(120, 3150, 3200));
    }

    [Fact]
    public void Similaridade_ignora_guid_e_data()
    {
        var a = """{"ok":true,"traceId":"3f2504e0-4f89-11d3-9a0c-0305e82c3301","em":"2026-12-09T12:00:00Z"}""";
        var b = """{"ok":true,"traceId":"9a7b1c2d-1111-2222-3333-444455556666","em":"2026-12-09T12:00:01.123Z"}""";
        Assert.True(SqliAnalise.Parecidas(R(200, a), R(200, b)));
    }
}
